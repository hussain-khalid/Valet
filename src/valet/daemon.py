"""valetd daemon: holds vault, policy, proxy, scrubber, and audit log."""

from __future__ import annotations

import asyncio
import ctypes
import ctypes.util
import logging
import os
import resource
import socket
import stat
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Annotated, Any

import httpx
import typer
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from uvicorn.protocols.http.h11_impl import H11Protocol

from valet.audit import AuditLogger
from valet.auth import (
    PeerCredentials,
    generate_session_token,
    get_peer_credentials,
    set_unix_socket_permissions,
    write_session_token,
)
from valet.config import DaemonConfig, PolicyConfig, PolicyError, load_daemon_config, load_policy
from valet.proxy import ProxyConfig, create_proxy_app
from valet.vault import EncryptedFileBackend, Vault, VaultError, default_data_dir

DEV_MODE_WARNING = "Dev mode: not a security boundary against a malicious agent."
_LOGGER = logging.getLogger("valet.daemon")


class DaemonError(Exception):
    """Raised when daemon configuration or startup checks fail."""


def _try_mlockall() -> bool:
    """Attempt to lock process memory against swapping (MCL_CURRENT | MCL_FUTURE)."""
    try:
        libc_name = ctypes.util.find_library("c")
        if not libc_name:
            return False
        libc = ctypes.CDLL(libc_name)
        if not hasattr(libc, "mlockall"):
            return False
        # MCL_CURRENT=1, MCL_FUTURE=2 on Linux; 1|2=3
        mcl_flags = 3
        return libc.mlockall(mcl_flags) == 0
    except OSError:
        return False


def apply_process_hardening(*, enable_ptrace_deny: bool = True) -> None:
    """Harden the daemon process: umask 0077, core=0, non-dumpable, and mlockall."""
    os.umask(0o077)
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (OSError, ValueError) as exc:
        _LOGGER.warning("failed to disable core dumps via setrlimit: %s", exc)

    if sys.platform.startswith("linux"):
        try:
            libc_name = ctypes.util.find_library("c")
            if libc_name:
                libc = ctypes.CDLL(libc_name)
                # PR_SET_DUMPABLE = 4
                libc.prctl(4, 0, 0, 0, 0)
        except OSError as exc:
            _LOGGER.warning("failed to set PR_SET_DUMPABLE=0: %s", exc)
    elif sys.platform == "darwin" and enable_ptrace_deny:
        try:
            libc_name = ctypes.util.find_library("c")
            if libc_name:
                libc = ctypes.CDLL(libc_name)
                # PT_DENY_ATTACH = 31 on macOS
                libc.ptrace(31, 0, 0, 0)
        except OSError as exc:
            _LOGGER.warning("failed to set PT_DENY_ATTACH: %s", exc)

    if not _try_mlockall():
        _LOGGER.warning("mlockall failed or is not permitted; secret pages may be swappable")


def _check_parent_dirs(label: str, path: Path, allowed_uids: list[int]) -> None:
    """Verify no parent directory of *path* is writable by allowed_uids or group/world."""
    for parent in path.resolve().parents:
        try:
            st = os.stat(parent)
        except OSError:
            continue
        mode = stat.S_IMODE(st.st_mode)
        if st.st_uid in allowed_uids:
            raise DaemonError(
                f"parent directory {parent} of {label} file is owned by allowed agent uid "
                f"{st.st_uid}"
            )
        if mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise DaemonError(
                f"parent directory {parent} of {label} file is group/world writable ({oct(mode)})"
            )


def _check_no_symlink(label: str, path: Path) -> os.stat_result | None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(st.st_mode):
        raise DaemonError(f"{label} file {path} must not be a symlink")
    return st


def _check_secret_file_perms(
    label: str,
    path: Path,
    allowed_uids: list[int],
    *,
    allow_container_token_read: bool = False,
) -> None:
    _check_parent_dirs(label, path, allowed_uids)
    st = _check_no_symlink(label, path)
    if st is None:
        return
    mode = stat.S_IMODE(st.st_mode)
    if st.st_uid in allowed_uids:
        raise DaemonError(f"{label} file {path} is owned by allowed agent uid {st.st_uid}")
    forbidden_bits = (
        (stat.S_IWGRP | stat.S_IXGRP | stat.S_IWOTH | stat.S_IXOTH)
        if allow_container_token_read
        else (stat.S_IRWXG | stat.S_IRWXO)
    )
    if mode & forbidden_bits:
        raise DaemonError(
            f"{label} file {path} has overly permissive mode {oct(mode)}; must not be "
            "group/world readable or writable"
        )


def _check_config_file_perms(label: str, path: Path, allowed_uids: list[int]) -> None:
    _check_parent_dirs(label, path, allowed_uids)
    st = _check_no_symlink(label, path)
    if st is None:
        return
    mode = stat.S_IMODE(st.st_mode)
    if st.st_uid in allowed_uids:
        raise DaemonError(f"{label} file {path} is owned by allowed agent uid {st.st_uid}")
    if mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise DaemonError(
            f"{label} file {path} is group/world writable ({oct(mode)})"
        )


def verify_isolated_file_permissions(
    *,
    dcfg: DaemonConfig,
    daemon_config_path: Path | None = None,
    vault_path: Path | None = None,
) -> None:
    """Fail closed in isolated mode if vault, audit, token, policy, or config perms are unsafe."""
    if dcfg.mode != "isolated":
        return

    allowed_uids = list(dcfg.allowed_uids)
    resolved_vault = vault_path or (default_data_dir() / "vault.enc")
    resolved_audit = (
        Path(dcfg.audit_log) if dcfg.audit_log else (default_data_dir() / "audit.jsonl")
    )
    resolved_token = (
        Path(dcfg.token_file) if dcfg.token_file else (default_data_dir() / "session.token")
    )
    resolved_policy = Path(dcfg.policy_path)

    _check_secret_file_perms("vault", resolved_vault, allowed_uids)
    _check_secret_file_perms("audit", resolved_audit, allowed_uids)
    _check_secret_file_perms(
        "token",
        resolved_token,
        allowed_uids,
        allow_container_token_read=(dcfg.container_mode or bool(dcfg.allowed_gids)),
    )
    if dcfg.vault_passphrase_file is not None:
        _check_secret_file_perms(
            "vault passphrase", Path(dcfg.vault_passphrase_file), allowed_uids
        )
    _check_config_file_perms("policy", resolved_policy, allowed_uids)
    if daemon_config_path is not None:
        _check_config_file_perms("daemon config", daemon_config_path, allowed_uids)
    if dcfg.socket_path is not None:
        sock_path = Path(dcfg.socket_path)
        _check_parent_dirs("socket", sock_path, allowed_uids)
        _check_no_symlink("socket", sock_path)


def validate_strict_mode_startup(
    *,
    dcfg: DaemonConfig,
    policy: PolicyConfig,
    daemon_config_path: Path | None = None,
    vault_path: Path | None = None,
) -> None:
    """Enforce strict-mode invariants: isolated mode only and passing 7b file checks."""
    if not (dcfg.strict or policy.strict):
        return
    if dcfg.mode != "isolated":
        raise DaemonError("strict mode requires isolated mode (refusing to start in dev mode)")
    verify_isolated_file_permissions(
        dcfg=dcfg,
        daemon_config_path=daemon_config_path,
        vault_path=vault_path,
    )


class PeerCredH11Protocol(H11Protocol):
    """Uvicorn H11Protocol that attaches Unix socket PeerCredentials to ASGI scope."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._peer_creds: PeerCredentials | None = None
        orig_app = self.app

        async def _app_with_peer_creds(
            scope: dict[str, Any], receive: Any, send: Any
        ) -> None:
            if self._peer_creds is not None:
                scope["valet.peer_creds"] = self._peer_creds
            await orig_app(scope, receive, send)

        self.app = _app_with_peer_creds

    def connection_made(self, transport: asyncio.Transport) -> None:  # type: ignore[override]
        super().connection_made(transport)
        sock = transport.get_extra_info("socket")
        if sock is not None:
            self._peer_creds = get_peer_credentials(sock)


def _systemd_listen_fd(expected_socket_path: Path) -> int | None:
    """Return the systemd-passed LISTEN_FDS socket matching *expected_socket_path*."""
    if os.environ.get("LISTEN_PID") != str(os.getpid()):
        return None
    raw = os.environ.get("LISTEN_FDS")
    if raw is None:
        return None
    try:
        count = int(raw)
    except ValueError as exc:
        raise DaemonError(f"invalid LISTEN_FDS value {raw!r}") from exc
    if count <= 0:
        return None

    expected = expected_socket_path.resolve()
    for fd in range(3, 3 + count):
        try:
            probe = socket.fromfd(fd, socket.AF_UNIX, socket.SOCK_STREAM)
        except OSError:
            continue
        try:
            if probe.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM:
                continue
            accept_conn = getattr(socket, "SO_ACCEPTCONN", None)
            if accept_conn is not None:
                try:
                    if not probe.getsockopt(socket.SOL_SOCKET, accept_conn):
                        continue
                except OSError:
                    pass
            name = probe.getsockname()
        except OSError:
            continue
        finally:
            probe.close()
        if isinstance(name, bytes):
            name = os.fsdecode(name)
        if isinstance(name, str) and Path(name).resolve() == expected:
            return fd
    raise DaemonError(
        f"systemd passed {count} socket(s) via LISTEN_FDS but none matches {expected_socket_path}"
    )


def create_unix_uvicorn_config(
    app: Starlette,
    sock_path: Path,
    log_level: str = "warning",
    *,
    fd: int | None = None,
) -> uvicorn.Config:
    """Create a uvicorn Config bound to a Unix domain socket with PeerCredH11Protocol."""
    if fd is not None:
        return uvicorn.Config(
            app,
            fd=fd,
            http=PeerCredH11Protocol,
            access_log=False,
            log_level=log_level,
        )
    return uvicorn.Config(
        app,
        uds=str(sock_path),
        http=PeerCredH11Protocol,
        access_log=False,
        log_level=log_level,
    )


daemon_app = typer.Typer(
    name="valetd",
    help="Valet credential broker daemon.",
    no_args_is_help=True,
)


def create_agent_app(
    *,
    policy: PolicyConfig,
    vault: Vault,
    session_token: str | None = None,
    require_token: bool = True,
    audit_logger: AuditLogger | None = None,
    allowed_uids: list[int] | None = None,
    allowed_gids: list[int] | None = None,
    peer_cred_resolver: Callable[[Mapping[str, Any]], PeerCredentials | None] | None = None,
    allowed_host_headers: frozenset[str] = frozenset({"localhost", "127.0.0.1"}),
    strict: bool = True,
    isolated: bool = False,
    upstream_scheme: str = "https",
    upstream_port: int | None = None,
    upstream_transport: httpx.AsyncBaseTransport | None = None,
    allow_insecure_upstream_for_tests: bool = False,
) -> Starlette:
    """Create the agent-facing ASGI app. Never exposes admin routes."""
    return create_proxy_app(
        ProxyConfig(
            policy=policy,
            vault=vault,
            session_token=session_token,
            require_token=require_token,
            audit_logger=audit_logger,
            allowed_uids=allowed_uids,
            allowed_gids=allowed_gids,
            peer_cred_resolver=peer_cred_resolver,
            allowed_host_headers=allowed_host_headers,
            strict=strict,
            isolated=isolated,
            upstream_scheme=upstream_scheme,
            upstream_port=upstream_port,
            upstream_transport=upstream_transport,
            allow_insecure_upstream_for_tests=allow_insecure_upstream_for_tests,
        )
    )


def build_daemon_agent_app(
    *,
    dcfg: DaemonConfig,
    policy: PolicyConfig,
    vault: Vault,
    session_token: str,
    audit_logger: AuditLogger | None = None,
    peer_cred_resolver: Callable[[Mapping[str, Any]], PeerCredentials | None] | None = None,
    upstream_scheme: str = "https",
    upstream_port: int | None = None,
    upstream_transport: httpx.AsyncBaseTransport | None = None,
    allow_insecure_upstream_for_tests: bool = False,
) -> Starlette:
    """Build the agent app from DaemonConfig, enforcing isolation invariants."""
    if dcfg.mode == "isolated" and dcfg.socket_path is None and not dcfg.container_mode:
        raise DaemonError(
            "isolated mode over TCP is refused unless container_mode=True is set"
        )

    if dcfg.mode == "isolated" and not dcfg.container_mode:
        # If both allowlists are empty in isolated host mode, deny everyone.
        allowed_gids = list(dcfg.allowed_gids) if dcfg.allowed_gids else None
        if dcfg.allowed_uids:
            allowed_uids: list[int] | None = list(dcfg.allowed_uids)
        elif allowed_gids is not None:
            allowed_uids = None
        else:
            allowed_uids = []
    else:
        allowed_uids = list(dcfg.allowed_uids) if dcfg.allowed_uids else None
        allowed_gids = list(dcfg.allowed_gids) if dcfg.allowed_gids else None

    allowed_host_headers = (
        frozenset({"localhost", "127.0.0.1", "valet"})
        if dcfg.container_mode
        else frozenset({"localhost", "127.0.0.1"})
    )

    return create_agent_app(
        policy=policy,
        vault=vault,
        session_token=session_token,
        require_token=True,
        audit_logger=audit_logger,
        allowed_uids=allowed_uids,
        allowed_gids=allowed_gids,
        peer_cred_resolver=peer_cred_resolver,
        allowed_host_headers=allowed_host_headers,
        strict=dcfg.strict or policy.strict,
        isolated=(dcfg.mode == "isolated"),
        upstream_scheme=upstream_scheme,
        upstream_port=upstream_port,
        upstream_transport=upstream_transport,
        allow_insecure_upstream_for_tests=allow_insecure_upstream_for_tests,
    )


def create_admin_app(*, vault: Vault, policy: PolicyConfig) -> Starlette:
    """Create the separate admin-only ASGI app (aliases metadata only; never raw secrets)."""

    async def list_aliases(_request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "aliases": vault.list_aliases(),
                "policy_aliases": sorted(policy.aliases.keys()),
            }
        )

    return Starlette(
        routes=[
            Route("/admin/aliases", list_aliases, methods=["GET"]),
        ]
    )


@daemon_app.command("run")
def run_daemon(
    config_file: Annotated[
        Path,
        typer.Option("--config", "-c", help="Path to daemon YAML config."),
    ] = Path("/etc/valet/daemon.yaml"),
    host: Annotated[str, typer.Option("--host", help="Bind host for TCP dev/container mode.")] = (
        "127.0.0.1"
    ),
    port: Annotated[int, typer.Option("--port", help="Bind port for TCP dev/container mode.")] = (
        8443
    ),
) -> None:
    """Start the valetd daemon (requires a valid daemon config file)."""
    try:
        dcfg = load_daemon_config(config_file)
    except PolicyError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    typer.echo(f"valetd config: {config_file} (mode={dcfg.mode})")

    if dcfg.mode == "dev":
        typer.echo(f"WARNING: {DEV_MODE_WARNING}", err=True)
    else:
        apply_process_hardening()
        try:
            verify_isolated_file_permissions(dcfg=dcfg, daemon_config_path=config_file)
        except DaemonError as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(code=1) from exc

    try:
        loaded_policy = load_policy(dcfg.policy_path)
    except PolicyError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    try:
        validate_strict_mode_startup(
            dcfg=dcfg,
            policy=loaded_policy,
            daemon_config_path=config_file,
        )
    except DaemonError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if dcfg.vault_passphrase_file is not None:
        vault = Vault(
            backend=EncryptedFileBackend(passphrase_file=Path(dcfg.vault_passphrase_file))
        )
    else:
        vault = Vault()

    if not isinstance(vault.backend, EncryptedFileBackend) or (
        sys.stdin.isatty() or dcfg.vault_passphrase_file is not None
    ):
        try:
            # Unlock the vault and refuse to serve any legacy short secret.
            vault.validate_existing_secrets()
        except VaultError as exc:
            typer.echo(f"Error: refusing to use vault: {exc}", err=True)
            raise typer.Exit(code=1) from exc
    logger = AuditLogger(log_path=Path(dcfg.audit_log) if dcfg.audit_log else None)
    token = generate_session_token()
    token_mode = 0o644 if dcfg.container_mode else (0o640 if dcfg.allowed_gids else 0o600)
    agent_gid = dcfg.allowed_gids[0] if dcfg.allowed_gids else None
    token_path = write_session_token(
        token,
        path=Path(dcfg.token_file) if dcfg.token_file else None,
        mode=token_mode,
        gid=agent_gid,
    )

    try:
        agent_app = build_daemon_agent_app(
            dcfg=dcfg,
            policy=loaded_policy,
            vault=vault,
            session_token=token,
            audit_logger=logger,
        )
    except DaemonError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    async def _periodic_perm_watch(server: uvicorn.Server, interval: float = 60.0) -> None:
        while not server.should_exit:
            await asyncio.sleep(interval)
            if dcfg.mode == "isolated":
                try:
                    verify_isolated_file_permissions(dcfg=dcfg, daemon_config_path=config_file)
                except DaemonError as exc:
                    _LOGGER.error("periodic permission check failed, shutting down: %s", exc)
                    server.should_exit = True
                    return

    if dcfg.socket_path is not None:
        sock_path = Path(dcfg.socket_path)
        try:
            inherited_fd = _systemd_listen_fd(sock_path)
        except DaemonError as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(code=1) from exc
        if inherited_fd is None:
            if sock_path.exists():
                sock_path.unlink()
            typer.echo(f"valetd listening on unix://{sock_path}")
            ucfg = create_unix_uvicorn_config(agent_app, sock_path, log_level="warning")
        else:
            typer.echo(f"valetd listening on systemd socket {sock_path} (fd {inherited_fd})")
            ucfg = create_unix_uvicorn_config(
                agent_app, sock_path, log_level="warning", fd=inherited_fd
            )
        typer.echo(f"Session token file: {token_path}")
        typer.echo(f"Audit log: {logger.log_path}")
        server = uvicorn.Server(ucfg)
        orig_startup = server.startup

        async def _startup_with_perms(sockets: list[object] | None = None) -> None:
            await orig_startup(sockets=sockets)  # type: ignore[arg-type]
            if inherited_fd is None:
                set_unix_socket_permissions(sock_path, 0o660, gid=agent_gid)
            asyncio.create_task(_periodic_perm_watch(server))

        server.startup = _startup_with_perms  # type: ignore[method-assign]
        server.run()
        return

    typer.echo(f"valetd URL: http://{host}:{port}/<alias>/<path>")
    typer.echo(f"Session token file: {token_path}")
    typer.echo(f"Audit log: {logger.log_path}")
    ucfg_tcp = uvicorn.Config(
        agent_app, host=host, port=port, access_log=False, log_level="warning"
    )
    server_tcp = uvicorn.Server(ucfg_tcp)
    orig_tcp_startup = server_tcp.startup

    async def _tcp_startup(sockets: list[object] | None = None) -> None:
        await orig_tcp_startup(sockets=sockets)  # type: ignore[arg-type]
        asyncio.create_task(_periodic_perm_watch(server_tcp))

    server_tcp.startup = _tcp_startup  # type: ignore[method-assign]
    server_tcp.run()


if __name__ == "__main__":
    daemon_app()

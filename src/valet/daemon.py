"""valetd daemon: holds vault, policy, proxy, scrubber, and audit log."""

from __future__ import annotations

import asyncio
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
from valet.vault import Vault

DEV_MODE_WARNING = "Dev mode: not a security boundary against a malicious agent."


class DaemonError(Exception):
    """Raised when daemon configuration or startup checks fail."""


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


def create_unix_uvicorn_config(
    app: Starlette, sock_path: Path, log_level: str = "warning"
) -> uvicorn.Config:
    """Create a uvicorn Config bound to a Unix domain socket with PeerCredH11Protocol."""
    return uvicorn.Config(
        app,
        uds=str(sock_path),
        http=PeerCredH11Protocol,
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
        # Empty allowed_uids in isolated host mode must deny everyone (not disable checks)
        allowed_uids: list[int] | None = list(dcfg.allowed_uids)
        allowed_gids: list[int] | None = list(dcfg.allowed_gids) if dcfg.allowed_gids else None
    else:
        allowed_uids = list(dcfg.allowed_uids) if dcfg.allowed_uids else None
        allowed_gids = list(dcfg.allowed_gids) if dcfg.allowed_gids else None

    return create_agent_app(
        policy=policy,
        vault=vault,
        session_token=session_token,
        require_token=True,
        audit_logger=audit_logger,
        allowed_uids=allowed_uids,
        allowed_gids=allowed_gids,
        peer_cred_resolver=peer_cred_resolver,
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
        Path | None,
        typer.Option("--config", "-c", help="Path to daemon YAML config."),
    ] = None,
    policy: Annotated[
        Path, typer.Option("--policy", "-p", help="Path to YAML policy file.")
    ] = Path("policy.yaml"),
    host: Annotated[str, typer.Option("--host", help="Bind host for TCP dev mode.")] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port", help="Bind port for TCP dev mode.")] = 8443,
    unix_socket: Annotated[
        Path | None,
        typer.Option("--unix-socket", help="Bind agent-facing Unix domain socket."),
    ] = None,
    dev: Annotated[
        bool,
        typer.Option("--dev", help="Run in dev/compat mode (same user, not a sandbox)."),
    ] = False,
) -> None:
    """Start the valetd daemon."""
    if config_file is not None:
        try:
            dcfg = load_daemon_config(config_file)
        except PolicyError as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(code=1) from exc
    else:
        dcfg = DaemonConfig(
            mode="dev" if dev else "isolated",
            socket_path=str(unix_socket) if unix_socket else None,
            policy_path=str(policy),
        )

    if dcfg.mode == "dev":
        typer.echo(f"WARNING: {DEV_MODE_WARNING}", err=True)

    try:
        loaded_policy = load_policy(dcfg.policy_path)
    except PolicyError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    vault = Vault()
    logger = AuditLogger(log_path=Path(dcfg.audit_log) if dcfg.audit_log else None)
    token = generate_session_token()
    token_path = write_session_token(
        token, path=Path(dcfg.token_file) if dcfg.token_file else None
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

    if dcfg.socket_path is not None:
        sock_path = Path(dcfg.socket_path)
        if sock_path.exists():
            sock_path.unlink()
        typer.echo(f"valetd listening on unix://{sock_path}")
        typer.echo(f"Session token file: {token_path}")
        typer.echo(f"Audit log: {logger.log_path}")
        ucfg = create_unix_uvicorn_config(agent_app, sock_path, log_level="warning")
        server = uvicorn.Server(ucfg)
        orig_startup = server.startup

        async def _startup_with_perms(sockets: list[object] | None = None) -> None:
            await orig_startup(sockets=sockets)  # type: ignore[arg-type]
            set_unix_socket_permissions(sock_path, 0o660)

        server.startup = _startup_with_perms  # type: ignore[method-assign]
        server.run()
        return

    typer.echo(f"valetd URL: http://{host}:{port}/<alias>/<path>")
    typer.echo(f"Session token file: {token_path}")
    typer.echo(f"Audit log: {logger.log_path}")
    uvicorn.run(agent_app, host=host, port=port, log_level="warning")


if __name__ == "__main__":
    daemon_app()

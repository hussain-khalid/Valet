"""valetd daemon: holds vault, policy, proxy, scrubber, and audit log."""

from __future__ import annotations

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

from valet.audit import AuditLogger
from valet.auth import (
    PeerCredentials,
    generate_session_token,
    set_unix_socket_permissions,
    write_session_token,
)
from valet.config import DaemonConfig, PolicyConfig, PolicyError, load_daemon_config, load_policy
from valet.proxy import ProxyConfig, create_proxy_app
from valet.vault import Vault

DEV_MODE_WARNING = "Dev mode: not a security boundary against a malicious agent."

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

    agent_app = create_agent_app(
        policy=loaded_policy,
        vault=vault,
        session_token=token,
        require_token=True,
        audit_logger=logger,
        allowed_uids=dcfg.allowed_uids or None,
        allowed_gids=dcfg.allowed_gids or None,
    )

    if dcfg.socket_path is not None:
        sock_path = Path(dcfg.socket_path)
        if sock_path.exists():
            sock_path.unlink()
        typer.echo(f"valetd listening on unix://{sock_path}")
        typer.echo(f"Session token file: {token_path}")
        typer.echo(f"Audit log: {logger.log_path}")
        ucfg = uvicorn.Config(agent_app, uds=str(sock_path), log_level="warning")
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

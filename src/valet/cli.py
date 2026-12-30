"""CLI entrypoint for valet."""

from __future__ import annotations

import getpass
import json
import sys
from pathlib import Path
from typing import Annotated

import typer
import uvicorn

from valet.audit import AuditLogger
from valet.auth import (
    generate_session_token,
    set_unix_socket_permissions,
    write_session_token,
)
from valet.config import PolicyError, load_daemon_config, load_policy
from valet.execwrap import ExecConfig, ExecError, run_exec
from valet.proxy import ProxyConfig, create_proxy_app
from valet.vault import EncryptedFileBackend, Vault, VaultError, validate_alias

app = typer.Typer(
    name="valet",
    help="Local credential broker for AI coding agents.",
    no_args_is_help=True,
)
admin_app = typer.Typer(
    name="admin",
    help="Human-only vault administration commands (run as the valet user).",
    no_args_is_help=True,
)
app.add_typer(admin_app, name="admin")


def _get_vault() -> Vault:
    cfg_path = _default_daemon_config_path()
    if cfg_path.exists():
        try:
            dcfg = load_daemon_config(cfg_path)
        except PolicyError:
            dcfg = None
        if dcfg is not None and dcfg.vault_passphrase_file is not None:
            return Vault(
                backend=EncryptedFileBackend(passphrase_file=Path(dcfg.vault_passphrase_file))
            )
    return Vault()


def _stdin_is_tty() -> bool:
    return sys.stdin.isatty()


def _default_daemon_config_path() -> Path:
    return Path("/etc/valet/daemon.yaml")


def _resolve_cli_mode() -> tuple[Path, str]:
    cfg_path = _default_daemon_config_path()
    if not cfg_path.exists():
        return cfg_path, "dev"
    try:
        dcfg = load_daemon_config(cfg_path)
    except PolicyError as exc:
        typer.echo(f"Error: failed to read daemon config {cfg_path}: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    return cfg_path, dcfg.mode


def _fail_if_isolated_mode(cmd_name: str, replacement: str) -> None:
    cfg_path, mode = _resolve_cli_mode()
    typer.echo(f"Valet config: {cfg_path} (mode={mode})", err=True)
    if mode == "isolated":
        typer.echo(
            f"Error: plain 'valet {cmd_name}' is disabled in isolated mode; "
            f"use '{replacement}'.",
            err=True,
        )
        raise typer.Exit(code=1)


@admin_app.command("add")
def admin_add_secret(
    alias: str = typer.Argument(..., help="Policy alias name for this secret."),
) -> None:
    """Store a secret for ALIAS via hidden interactive terminal input."""
    _add_secret_impl(alias)


@app.command("add")
def add_secret(
    alias: str = typer.Argument(..., help="Policy alias name for this secret."),
) -> None:
    """Store a secret for ALIAS via hidden interactive terminal input (dev mode)."""
    _fail_if_isolated_mode("add", "valet admin add")
    _add_secret_impl(alias)


def _add_secret_impl(alias: str) -> None:
    try:
        validate_alias(alias)
    except VaultError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if not _stdin_is_tty():
        typer.echo(
            "Error: 'valet add' requires an interactive terminal (TTY). "
            "Never pipe secrets from stdin or pass them as CLI arguments.",
            err=True,
        )
        raise typer.Exit(code=1)

    secret = getpass.getpass(f"Enter secret for '{alias}': ")
    if not secret:
        typer.echo("Error: secret must not be empty.", err=True)
        raise typer.Exit(code=1)

    try:
        vault = _get_vault()
        vault.store(alias, secret)
    except VaultError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    typer.echo(f"Stored secret for alias '{alias}'.")


@admin_app.command("list")
@app.command("list")
def list_secrets() -> None:
    """List stored secret aliases (never prints secret values)."""
    try:
        vault = _get_vault()
        aliases = vault.list_aliases()
    except VaultError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if not aliases:
        typer.echo("No aliases stored.")
        return

    for alias in aliases:
        typer.echo(alias)


@admin_app.command("remove")
def admin_remove_secret(
    alias: str = typer.Argument(..., help="Policy alias name to remove."),
) -> None:
    """Remove a stored secret by alias."""
    _remove_secret_impl(alias)


@app.command("remove")
def remove_secret(
    alias: str = typer.Argument(..., help="Policy alias name to remove."),
) -> None:
    """Remove a stored secret by alias (dev mode)."""
    _fail_if_isolated_mode("remove", "valet admin remove")
    _remove_secret_impl(alias)


def _remove_secret_impl(alias: str) -> None:
    try:
        validate_alias(alias)
        vault = _get_vault()
        removed = vault.remove(alias)
    except VaultError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if not removed:
        typer.echo(f"Alias '{alias}' not found.", err=True)
        raise typer.Exit(code=1)

    typer.echo(f"Removed alias '{alias}'.")


@app.command("serve")
def serve_proxy(
    policy: Annotated[
        Path, typer.Option("--policy", "-p", help="Path to YAML policy file.")
    ] = Path("policy.yaml"),
    host: Annotated[str, typer.Option("--host", help="Bind host for HTTP proxy.")] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port", help="Bind port for HTTP proxy.")] = 8443,
    unix_socket: Annotated[
        Path | None,
        typer.Option("--unix-socket", help="Bind to a Unix domain socket (0600) instead of TCP."),
    ] = None,
    token_file: Annotated[
        Path | None,
        typer.Option("--token-file", help="Path to write the per-session X-Broker-Token."),
    ] = None,
    audit_log: Annotated[
        Path | None, typer.Option("--audit-log", help="Path to JSONL audit log file.")
    ] = None,
) -> None:
    """Start the local HTTP egress proxy (dev/compat mode)."""
    _fail_if_isolated_mode("serve", "valetd run")
    typer.echo(
        "WARNING: Dev mode: not a security boundary against a malicious agent.",
        err=True,
    )
    try:
        loaded_policy = load_policy(policy)
    except PolicyError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    vault = _get_vault()
    logger = AuditLogger(log_path=audit_log)

    if unix_socket is not None:
        if unix_socket.exists():
            unix_socket.unlink()
        proxy_app = create_proxy_app(
            ProxyConfig(
                policy=loaded_policy,
                vault=vault,
                require_token=False,
                audit_logger=logger,
            )
        )
        typer.echo(f"Proxy listening on unix://{unix_socket}")
        typer.echo(f"Audit log: {logger.log_path}")
        config = uvicorn.Config(proxy_app, uds=str(unix_socket), log_level="warning")
        server = uvicorn.Server(config)
        # Set 0600 permissions after socket creation via startup hook
        orig_startup = server.startup

        async def _startup_with_perms(sockets: list[object] | None = None) -> None:
            await orig_startup(sockets=sockets)  # type: ignore[arg-type]
            set_unix_socket_permissions(unix_socket)

        server.startup = _startup_with_perms  # type: ignore[method-assign]
        server.run()
        return

    token = generate_session_token()
    written_token_path = write_session_token(token, path=token_file)
    proxy_app = create_proxy_app(
        ProxyConfig(
            policy=loaded_policy,
            vault=vault,
            session_token=token,
            require_token=True,
            audit_logger=logger,
        )
    )
    typer.echo(f"Proxy URL: http://{host}:{port}/<alias>/<path>")
    typer.echo(f"Session token file: {written_token_path}")
    typer.echo(f"Audit log: {logger.log_path}")
    uvicorn.run(proxy_app, host=host, port=port, log_level="warning")


@app.command(
    "exec",
    context_settings={"allow_extra_args": True, "ignore_unknown_options": True},
)
def exec_command(
    ctx: typer.Context,
    alias: Annotated[str, typer.Argument(help="Policy alias name.")],
    policy: Annotated[
        Path, typer.Option("--policy", "-p", help="Path to YAML policy file.")
    ] = Path("policy.yaml"),
    audit_log: Annotated[
        Path | None, typer.Option("--audit-log", help="Path to JSONL audit log file.")
    ] = None,
    timeout: Annotated[
        float, typer.Option("--timeout", help="Command timeout in seconds.")
    ] = 30.0,
) -> None:
    """Run an allowlisted command with the alias secret injected into its environment."""
    try:
        loaded_policy = load_policy(policy)
    except PolicyError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    argv = list(ctx.args)
    if argv and argv[0] == "--":
        argv = argv[1:]

    vault = _get_vault()
    logger = AuditLogger(log_path=audit_log)

    try:
        result = run_exec(
            alias=alias,
            argv=argv,
            config=ExecConfig(
                policy=loaded_policy,
                vault=vault,
                audit_logger=logger,
                timeout_seconds=timeout,
                strict=loaded_policy.strict,
            ),
        )
    except ExecError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if result.stdout:
        sys.stdout.write(result.stdout)
        sys.stdout.flush()
    if result.stderr:
        sys.stderr.write(result.stderr)
        sys.stderr.flush()
    raise typer.Exit(code=result.exit_code)


@app.command("init")
def init_cmd(
    target: Annotated[
        str,
        typer.Option("--for", help="Target agent/runtime: claude-code, cursor, or docker."),
    ] = "claude-code",
    out_dir: Annotated[
        Path,
        typer.Option("--dir", help="Directory to write starter policy.yaml and daemon.yaml."),
    ] = Path(".valet"),
    force: Annotated[
        bool,
        typer.Option("--force", help="Overwrite existing policy.yaml / daemon.yaml."),
    ] = False,
) -> None:
    """Scaffold starter Valet configs and print agent setup instructions."""
    normalized = target.strip().lower()
    if normalized not in {"claude-code", "cursor", "docker"}:
        typer.echo(
            "Error: --for must be one of: claude-code, cursor, docker",
            err=True,
        )
        raise typer.Exit(code=1)

    out_dir.mkdir(parents=True, exist_ok=True)
    policy_file = out_dir / "policy.yaml"
    daemon_file = out_dir / "daemon.yaml"
    if not force and (policy_file.exists() or daemon_file.exists()):
        typer.echo(
            f"Error: {policy_file} or {daemon_file} already exists (pass --force to overwrite)",
            err=True,
        )
        raise typer.Exit(code=1)

    policy_yaml = (
        "version: 1\n"
        "strict: true\n"
        "aliases:\n"
        "  anthropic:\n"
        "    allowed_hosts: [\"api.anthropic.com\"]\n"
        "    inject:\n"
        "      type: header\n"
        "      name: x-api-key\n"
        "      format: \"{secret}\"\n"
        "  github:\n"
        "    allowed_hosts: [\"api.github.com\"]\n"
        "    inject:\n"
        "      type: header\n"
        "      name: Authorization\n"
        "      format: \"token {secret}\"\n"
    )
    container_line = "container_mode: true\n" if normalized == "docker" else ""
    daemon_yaml = (
        "version: 1\n"
        "mode: isolated\n"
        f"{container_line}"
        "strict: true\n"
        f"policy_path: {policy_file}\n"
    )

    policy_file.write_text(policy_yaml, encoding="utf-8")
    daemon_file.write_text(daemon_yaml, encoding="utf-8")

    typer.echo(f"Created {policy_file} and {daemon_file} (target={normalized}).")
    typer.echo("\nNext steps:")
    if normalized == "claude-code":
        typer.echo("  1. Add your key in a human terminal: valet admin add anthropic")
        typer.echo("  2. Start valetd (isolated user) or valet serve (dev mode)")
        typer.echo("  3. Point Claude Code at Valet with a dummy key:")
        typer.echo("     export ANTHROPIC_BASE_URL=http://127.0.0.1:8443/anthropic")
        typer.echo("     export ANTHROPIC_API_KEY=dummy-key-replaced-by-valet")
    elif normalized == "cursor":
        typer.echo("  1. Add your keys in a human terminal: valet admin add github")
        typer.echo("  2. Add Valet MCP to Cursor (.cursor/mcp.json):")
        typer.echo(
            '     {"mcpServers": {"valet": {"command": "python3", '
            '"args": ["examples/mcp_server.py"]}}}'
        )
    else:
        typer.echo("  1. Create deploy/secrets/vault_passphrase (chmod 0400)")
        typer.echo(
            "  2. Start the sidecar stack: docker compose -f deploy/docker-compose.yml up -d"
        )
        typer.echo(
            "  3. Add keys: docker compose -f deploy/docker-compose.yml "
            "exec valet valet admin add anthropic"
        )


@app.command("audit")
def audit_cmd(
    log: Annotated[
        Path | None,
        typer.Option("--log", help="Path to audit.jsonl (defaults to standard data dir)."),
    ] = None,
    limit: Annotated[
        int,
        typer.Option("--limit", "-n", min=1, help="Number of recent audit entries to show."),
    ] = 20,
) -> None:
    """Display recent Valet audit log entries (read-only, never accesses the vault)."""
    from valet.auth import default_data_dir

    log_path = log or (default_data_dir() / "audit.jsonl")
    if not log_path.exists():
        typer.echo(f"Error: audit log not found at {log_path}", err=True)
        raise typer.Exit(code=1)

    lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    for raw in lines[-limit:]:
        try:
            entry = json.loads(raw)
        except json.JSONDecodeError:
            typer.echo(raw)
            continue
        ts = str(entry.get("timestamp", ""))
        decision = str(entry.get("decision", "")).upper()
        alias = str(entry.get("alias", "-"))
        mode = str(entry.get("mode", "-"))
        target = str(entry.get("target", "-"))
        status = entry.get("status", "-")
        reason = entry.get("reason")
        suffix = f" reason={reason}" if reason else ""
        typer.echo(
            f"{ts}  {decision:<7s}  {alias:<10s}  {mode:<4s}  "
            f"{target}  status={status}{suffix}"
        )


if __name__ == "__main__":
    app()

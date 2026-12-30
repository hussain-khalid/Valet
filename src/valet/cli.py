"""CLI entrypoint for valet."""

from __future__ import annotations

import getpass
import json
import os
import secrets as py_secrets
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Annotated

import typer
import uvicorn
import yaml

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
    """Resolve the daemon config the *CLI* should consult.

    Dev mode is project-local: prefer an explicit override, then the
    project-local `.valet/daemon.yaml` written by `valet init`, and only then
    the host-installed `/etc/valet/daemon.yaml` (isolated mode).
    """
    env = os.environ.get("VALET_DAEMON_CONFIG")
    if env:
        return Path(env)
    project_local = Path(".valet") / "daemon.yaml"
    if project_local.exists():
        return project_local
    return Path("/etc/valet/daemon.yaml")


def _default_policy_path() -> Path:
    """Resolve the default policy file for dev-mode commands."""
    cfg_path = _default_daemon_config_path()
    if cfg_path.exists():
        try:
            dcfg = load_daemon_config(cfg_path)
        except PolicyError:
            dcfg = None
        if dcfg is not None and dcfg.policy_path:
            return Path(dcfg.policy_path)
    project_local = Path(".valet") / "policy.yaml"
    if project_local.exists():
        return project_local
    return Path("policy.yaml")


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


def _ensure_alias_in_policy(alias: str) -> None:
    """Interactive helper: ask for the API host of an unknown alias and update policy."""
    if not _stdin_is_tty():
        # Never block automation/piped invocations on a prompt.
        return
    policy_path = _default_policy_path()
    if policy_path.exists():
        try:
            policy = load_policy(policy_path)
        except PolicyError as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(code=1) from exc
        if alias in policy.aliases:
            return

    host = typer.prompt(
        f"Allowed API host for '{alias}' (e.g. api.anthropic.com; egress is restricted to it)"
    ).strip()
    if (
        not host
        or "://" in host
        or "/" in host
        or ":" in host
        or "@" in host
        or "." not in host
    ):
        typer.echo(
            f"Error: {host!r} is not a plain hostname (no scheme, path, port, or userinfo).",
            err=True,
        )
        raise typer.Exit(code=1)

    if alias == "anthropic":
        inject_name, inject_format = "x-api-key", "{secret}"
    else:
        inject_name, inject_format = "Authorization", "Bearer {secret}"

    original_text = policy_path.read_text(encoding="utf-8") if policy_path.exists() else None
    data: dict = {}
    if original_text is not None:
        loaded = yaml.safe_load(original_text)
        if not isinstance(loaded, dict):
            typer.echo(
                f"Error: {policy_path} is not a valid policy mapping; "
                "fix it before adding aliases.",
                err=True,
            )
            raise typer.Exit(code=1)
        data = loaded
    data.setdefault("version", 1)
    aliases = data.setdefault("aliases", {})
    aliases[alias] = {
        "allowed_hosts": [host.lower()],
        "inject": {"type": "header", "name": inject_name, "format": inject_format},
    }
    try:
        policy_path.parent.mkdir(parents=True, exist_ok=True)
        policy_path.write_text(
            yaml.safe_dump(data, default_flow_style=False, sort_keys=True), encoding="utf-8"
        )
    except OSError as exc:
        typer.echo(f"Error: cannot update policy file {policy_path}: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    try:
        load_policy(policy_path)
    except PolicyError as exc:
        if original_text is not None:
            policy_path.write_text(original_text, encoding="utf-8")
        else:
            policy_path.unlink(missing_ok=True)
        typer.echo(f"Error: rejected by policy validation: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"Added alias '{alias}' (host {host.lower()}) to {policy_path}.")


def _add_secret_impl(alias: str) -> None:
    try:
        validate_alias(alias)
    except VaultError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    try:
        _ensure_alias_in_policy(alias)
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
        Path | None,
        typer.Option(
            "--policy", "-p", help="Path to YAML policy file (default: .valet/policy.yaml)."
        ),
    ] = None,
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
    policy_path = policy if policy is not None else _default_policy_path()
    try:
        loaded_policy = load_policy(policy_path)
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
        Path | None,
        typer.Option(
            "--policy", "-p", help="Path to YAML policy file (default: .valet/policy.yaml)."
        ),
    ] = None,
    audit_log: Annotated[
        Path | None, typer.Option("--audit-log", help="Path to JSONL audit log file.")
    ] = None,
    timeout: Annotated[
        float, typer.Option("--timeout", help="Command timeout in seconds.")
    ] = 30.0,
) -> None:
    """Run an allowlisted command with the alias secret injected into its environment."""
    policy_path = policy if policy is not None else _default_policy_path()
    try:
        loaded_policy = load_policy(policy_path)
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


_INIT_TARGETS: dict[str, dict[str, tuple[str, str, str]]] = {
    "claude-code": {
        "anthropic": ("api.anthropic.com", "x-api-key", "{secret}"),
    },
    "docker": {
        "anthropic": ("api.anthropic.com", "x-api-key", "{secret}"),
    },
    "cursor": {
        "github": ("api.github.com", "Authorization", "token {secret}"),
    },
}


def _init_key_prompt(target: str) -> tuple[str, str]:
    """Return (alias, human label) for the hidden key prompt of a target."""
    if target == "cursor":
        return "github", "GitHub token"
    return "anthropic", "Anthropic API key"


def _ensure_dev_passphrase_file(preferred: Path | None = None) -> Path:
    """Create a random per-user vault passphrase file if none exists (0600)."""
    from valet.vault import default_data_dir

    if preferred is not None:
        passphrase_file = preferred
        data_dir = preferred.parent
    else:
        data_dir = default_data_dir()
        passphrase_file = data_dir / "vault_passphrase"
    data_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(data_dir, 0o700)
    except OSError:
        pass
    if not passphrase_file.exists():
        passphrase_file.write_text(py_secrets.token_urlsafe(32) + "\n", encoding="utf-8")
    try:
        os.chmod(passphrase_file, 0o600)
    except OSError:
        pass
    return passphrase_file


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
        typer.Option("--force", help="Discard an existing .valet/policy.yaml and regenerate."),
    ] = False,
) -> None:
    """Set up Valet for an agent: write dev config + policy and store the key (hidden prompt)."""
    normalized = target.strip().lower()
    if normalized not in _INIT_TARGETS:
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

    # Reuse the existing dev passphrase when regenerating so the vault (and any
    # already-stored secrets) remain readable after `--force`.
    preferred_passphrase: Path | None = None
    if daemon_file.exists():
        try:
            old_cfg = load_daemon_config(daemon_file)
        except PolicyError:
            old_cfg = None
        if old_cfg is not None and old_cfg.vault_passphrase_file is not None:
            preferred_passphrase = Path(old_cfg.vault_passphrase_file)
    passphrase_file = _ensure_dev_passphrase_file(preferred_passphrase)
    daemon_doc = {
        "version": 1,
        "mode": "dev",
        "policy_path": str(policy_file.resolve()),
        "vault_passphrase_file": str(passphrase_file.resolve()),
    }
    daemon_file.write_text(
        yaml.safe_dump(daemon_doc, default_flow_style=False, sort_keys=True), encoding="utf-8"
    )
    typer.echo(f"Created {daemon_file} (dev mode, vault passphrase at {passphrase_file}).")

    data: dict = {"version": 1, "strict": True, "aliases": {}}
    aliases = data.setdefault("aliases", {})
    for alias, (host, header_name, header_format) in _INIT_TARGETS[normalized].items():
        aliases[alias] = {
            "allowed_hosts": [host],
            "inject": {"type": "header", "name": header_name, "format": header_format},
        }
    policy_file.write_text(
        yaml.safe_dump(data, default_flow_style=False, sort_keys=True), encoding="utf-8"
    )
    try:
        load_policy(policy_file)
    except PolicyError as exc:
        typer.echo(f"Error: generated policy is invalid: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    for alias, (host, header_name, header_format) in _INIT_TARGETS[normalized].items():
        typer.echo(
            f"Policy alias '{alias}' -> https://{host} "
            f"(header {header_name}, format {header_format!r})."
        )

    # Hidden prompt for the key (never piped, never in argv).
    key_alias, key_label = _init_key_prompt(normalized)
    stored = False
    if not _stdin_is_tty():
        typer.echo(
            f"No interactive terminal: skipping the {key_label} prompt. "
            f"Add it later with: valet admin add {key_alias}",
            err=True,
        )
    else:
        key = getpass.getpass(f"Enter {key_label} (hidden; Enter to skip): ")
        if key:
            try:
                vault = Vault(
                    backend=EncryptedFileBackend(passphrase_file=passphrase_file)
                )
                vault.store(key_alias, key)
                stored = True
            except VaultError as exc:
                typer.echo(f"Error: failed to store {key_alias} key: {exc}", err=True)
                raise typer.Exit(code=1) from exc
        else:
            typer.echo(f"No key entered; add one later with: valet admin add {key_alias}")
    if stored:
        typer.echo(f"Stored your {key_label} in the local vault under alias '{key_alias}'.")

    typer.echo("Dev mode: not a security boundary against a malicious agent.")
    if normalized == "claude-code":
        typer.echo("Next: valet run -- claude")
    elif normalized == "cursor":
        typer.echo("Next: add Valet MCP to Cursor (.cursor/mcp.json):")
        typer.echo(
            '  {"mcpServers": {"valet": {"command": "python3", '
            '"args": ["examples/mcp_server.py"]}}}'
        )
    else:
        typer.echo("Next: docker compose -f deploy/docker-compose.yml up -d --build")


def _build_agent_env(token: str, port: int) -> dict[str, str]:
    """Environment for a dev-mode agent child (e.g. Claude Code)."""
    env = dict(os.environ)
    env["VALET_PROXY_URL"] = f"http://127.0.0.1:{port}"
    env["ANTHROPIC_BASE_URL"] = f"http://127.0.0.1:{port}/anthropic"
    # Never let the real key reach the agent process: Claude Code sends this
    # value as x-api-key to the proxy, which overwrites it on egress.
    env["ANTHROPIC_API_KEY"] = "dummy-key-replaced-by-valet"
    # Claude Code sends ANTHROPIC_CUSTOM_HEADERS lines on every request.
    # X-Broker-Token is what authenticates it to Valet; preserve any other
    # custom headers the user already configured.
    existing_headers = env.get("ANTHROPIC_CUSTOM_HEADERS", "")
    header_lines = []
    for line in existing_headers.splitlines():
        if not line.strip():
            continue
        name = line.split(":", 1)[0].strip().lower()
        if name != "x-broker-token":
            header_lines.append(line)
    header_lines.append(f"X-Broker-Token: {token}")
    env["ANTHROPIC_CUSTOM_HEADERS"] = "\n".join(header_lines)
    # Real auth tokens have no business reaching the agent's environment.
    env.pop("ANTHROPIC_AUTH_TOKEN", None)
    env.pop("CLAUDE_CODE_OAUTH_TOKEN", None)
    return env


@app.command(
    "run",
    context_settings={"allow_extra_args": True, "ignore_unknown_options": True},
)
def run_cmd(
    ctx: typer.Context,
    policy: Annotated[
        Path | None,
        typer.Option(
            "--policy", "-p", help="Path to YAML policy file (default: .valet/policy.yaml)."
        ),
    ] = None,
    audit_log: Annotated[
        Path | None,
        typer.Option("--audit-log", help="Path to JSONL audit log file."),
    ] = None,
) -> None:
    """Start the dev proxy and run COMMAND with Claude-Code-compatible env vars (dev mode)."""
    argv = list(ctx.args)
    if argv and argv[0] == "--":
        argv = argv[1:]
    if not argv:
        typer.echo("Error: no command given. Usage: valet run -- claude", err=True)
        raise typer.Exit(code=2)

    cfg_path, mode = _resolve_cli_mode()
    if mode == "isolated":
        typer.echo(
            f"Error: 'valet run' is a dev-mode command (config {cfg_path} has mode=isolated); "
            "use the isolated agent/proxy setup instead.",
            err=True,
        )
        raise typer.Exit(code=1)

    policy_path = policy if policy is not None else _default_policy_path()
    try:
        loaded_policy = load_policy(policy_path)
    except PolicyError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    token = generate_session_token()
    proxy_app = create_proxy_app(
        ProxyConfig(
            policy=loaded_policy,
            vault=_get_vault(),
            session_token=token,
            require_token=True,
            audit_logger=AuditLogger(log_path=audit_log),
        )
    )
    server = uvicorn.Server(
        uvicorn.Config(proxy_app, host="127.0.0.1", port=0, log_level="warning")
    )
    server_thread = threading.Thread(target=server.run, daemon=True)
    server_thread.start()

    wait_until = time.monotonic() + 15.0
    while not server.started and time.monotonic() < wait_until:
        time.sleep(0.05)
    if not server.started:
        server.should_exit = True
        typer.echo("Error: dev proxy failed to start.", err=True)
        raise typer.Exit(code=1)
    port = int(server.servers[0].sockets[0].getsockname()[1])  # type: ignore[union-attr]

    typer.echo("Dev mode: not a security boundary against a malicious agent.", err=True)
    typer.echo(f"Proxy: http://127.0.0.1:{port}/<alias>/<path>", err=True)
    child_env = _build_agent_env(token=token, port=port)
    try:
        completed = subprocess.run(argv, env=child_env, check=False)
        exit_code = completed.returncode
    except KeyboardInterrupt:
        exit_code = 130
    except FileNotFoundError as exc:
        typer.echo(
            f"Error: cannot start {argv[0]!r} ({exc.strerror}); "
            "is it installed and on PATH?",
            err=True,
        )
        exit_code = 127
    finally:
        server.should_exit = True
        server_thread.join(timeout=5.0)
    raise typer.Exit(code=exit_code)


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

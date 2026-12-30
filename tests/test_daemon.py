"""Tests for Phase 7a: daemon/client split, peer credential check, and admin separation."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from valet.audit import AuditLogger
from valet.auth import PeerCredentials, generate_session_token
from valet.client import ValetClient
from valet.config import DaemonConfig, PolicyConfig, load_daemon_config
from valet.daemon import create_admin_app, create_agent_app
from valet.vault import EncryptedFileBackend, Vault

_FAKE_SECRET = "sk_test_FAKE_daemon_secret_777"


def _make_policy() -> PolicyConfig:
    return PolicyConfig.model_validate(
        {
            "version": 1,
            "aliases": {
                "stripe": {
                    "allowed_hosts": ["api.stripe.com"],
                    "inject": {
                        "type": "header",
                        "name": "Authorization",
                        "format": "Bearer {secret}",
                    },
                }
            },
        }
    )


def _make_vault(tmp_path: Path) -> Vault:
    v = Vault(
        backend=EncryptedFileBackend(
            vault_path=tmp_path / "vault.enc",
            passphrase_provider=lambda _c: "test-pw",
        )
    )
    v.store("stripe", _FAKE_SECRET)
    return v


def test_load_daemon_config(tmp_path: Path) -> None:
    cfg_path = tmp_path / "daemon.yaml"
    cfg_path.write_text(
        """
version: 1
mode: isolated
socket_path: /var/run/valet/valet.sock
admin_socket_path: /var/run/valet/admin.sock
allowed_uids: [1001]
allowed_gids: [1001]
policy_path: /etc/valet/policy.yaml
""",
        encoding="utf-8",
    )
    cfg = load_daemon_config(cfg_path)
    assert isinstance(cfg, DaemonConfig)
    assert cfg.mode == "isolated"
    assert cfg.allowed_uids == [1001]
    assert cfg.allowed_gids == [1001]


async def test_peer_cred_unauthorized_uid_refused_and_audited(tmp_path: Path) -> None:
    audit_path = tmp_path / "audit.jsonl"
    audit_logger = AuditLogger(log_path=audit_path, known_secrets={"stripe": _FAKE_SECRET})
    token = generate_session_token()

    async def ok(_req: Request) -> JSONResponse:
        return JSONResponse({"ok": True})

    upstream_app = Starlette(routes=[Route("/v1/charges", ok, methods=["GET"])])
    agent_app = create_agent_app(
        policy=_make_policy(),
        vault=_make_vault(tmp_path),
        session_token=token,
        audit_logger=audit_logger,
        allowed_uids=[1001],
        peer_cred_resolver=lambda _scope: PeerCredentials(uid=9999, gid=9999),
        upstream_scheme="http",
        allow_insecure_upstream_for_tests=True,
        upstream_transport=httpx.ASGITransport(app=upstream_app),
    )

    transport = httpx.ASGITransport(app=agent_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8443") as client:
        r = await client.get("/stripe/v1/charges", headers={"X-Broker-Token": token})
        assert r.status_code == 403
        assert "unauthorized peer" in r.text.lower()

    raw_audit = audit_path.read_text(encoding="utf-8")
    assert "denied" in raw_audit
    assert "peer_uid_not_allowed" in raw_audit


async def test_authorized_peer_still_requires_session_token(tmp_path: Path) -> None:
    audit_path = tmp_path / "audit.jsonl"
    audit_logger = AuditLogger(log_path=audit_path)
    token = generate_session_token()

    async def ok(_req: Request) -> JSONResponse:
        return JSONResponse({"ok": True})

    upstream_app = Starlette(routes=[Route("/v1/charges", ok, methods=["GET"])])
    agent_app = create_agent_app(
        policy=_make_policy(),
        vault=_make_vault(tmp_path),
        session_token=token,
        audit_logger=audit_logger,
        allowed_uids=[1001],
        peer_cred_resolver=lambda _scope: PeerCredentials(uid=1001, gid=1001),
        upstream_scheme="http",
        allow_insecure_upstream_for_tests=True,
        upstream_transport=httpx.ASGITransport(app=upstream_app),
    )

    transport = httpx.ASGITransport(app=agent_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8443") as client:
        # Authorized UID without session token -> 401
        r_no_tok = await client.get("/stripe/v1/charges")
        assert r_no_tok.status_code == 401

        # Authorized UID with valid session token -> 200
        r_ok = await client.get("/stripe/v1/charges", headers={"X-Broker-Token": token})
        assert r_ok.status_code == 200


async def test_admin_operations_unreachable_on_agent_socket_but_present_on_admin(
    tmp_path: Path,
) -> None:
    token = generate_session_token()
    vault = _make_vault(tmp_path)
    policy = _make_policy()

    agent_app = create_agent_app(
        policy=policy,
        vault=vault,
        session_token=token,
        allowed_uids=[1001],
        peer_cred_resolver=lambda _scope: PeerCredentials(uid=1001, gid=1001),
    )
    admin_app = create_admin_app(vault=vault, policy=policy)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=agent_app), base_url="http://127.0.0.1:8443"
    ) as agent_client:
        for path in ("/admin/aliases", "/admin/remove/stripe", "/_admin/aliases"):
            r = await agent_client.get(path, headers={"X-Broker-Token": token})
            assert r.status_code in (403, 404)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=admin_app), base_url="http://127.0.0.1:8443"
    ) as admin_client:
        r_list = await admin_client.get("/admin/aliases")
        assert r_list.status_code == 200
        assert r_list.json()["aliases"] == ["stripe"]


async def test_thin_client_talks_to_daemon(tmp_path: Path) -> None:
    token = generate_session_token()

    async def ok(_req: Request) -> JSONResponse:
        return JSONResponse({"echo": _FAKE_SECRET, "status": "ok"})

    upstream_app = Starlette(routes=[Route("/v1/charges", ok, methods=["GET"])])
    agent_app = create_agent_app(
        policy=_make_policy(),
        vault=_make_vault(tmp_path),
        session_token=token,
        allowed_uids=[1001],
        peer_cred_resolver=lambda _scope: PeerCredentials(uid=1001, gid=1001),
        upstream_scheme="http",
        allow_insecure_upstream_for_tests=True,
        upstream_transport=httpx.ASGITransport(app=upstream_app),
    )

    client = ValetClient(
        base_url="http://127.0.0.1:8443",
        session_token=token,
        transport=httpx.ASGITransport(app=agent_app),
    )
    resp = await client.request("GET", "stripe", "/v1/charges")
    assert resp.status_code == 200
    assert _FAKE_SECRET not in resp.text
    assert "[REDACTED:stripe]" in resp.text


async def test_real_unix_socket_peer_cred_allow_and_deny(tmp_path: Path) -> None:
    import os
    import tempfile
    import threading
    import time

    import uvicorn

    from valet.daemon import create_unix_uvicorn_config

    with tempfile.TemporaryDirectory(dir="/tmp", prefix="valet_") as sock_dir:
        os.chmod(sock_dir, 0o700)
        sock_path = Path(sock_dir) / "a.sock"
        sock_denied = Path(sock_dir) / "d.sock"
        token = generate_session_token()
        my_uid = os.getuid()
        audit_logger = AuditLogger(log_path=tmp_path / "audit.jsonl")

        async def ok(_req: Request) -> JSONResponse:
            return JSONResponse({"ok": True})

        upstream_app = Starlette(routes=[Route("/v1/charges", ok, methods=["GET"])])
        agent_app = create_agent_app(
            policy=_make_policy(),
            vault=_make_vault(tmp_path),
            session_token=token,
            audit_logger=audit_logger,
            allowed_uids=[my_uid],
            upstream_scheme="http",
            allow_insecure_upstream_for_tests=True,
            upstream_transport=httpx.ASGITransport(app=upstream_app),
        )

        server = uvicorn.Server(create_unix_uvicorn_config(agent_app, sock_path, log_level="error"))
        server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
        t1 = threading.Thread(target=server.run, daemon=True)
        t1.start()
        deadline = time.monotonic() + 5.0
        while not server.started and t1.is_alive() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert server.started, "uvicorn failed to start on unix socket"

        try:
            client = ValetClient(
                session_token=token,
                socket_path=sock_path,
                base_url="http://localhost",
            )
            r_ok = await client.request("GET", "stripe", "/v1/charges")
            assert r_ok.status_code == 200

            # Simulate a connection from a different UID
            agent_app_denied = create_agent_app(
                policy=_make_policy(),
                vault=_make_vault(tmp_path),
                session_token=token,
                audit_logger=audit_logger,
                allowed_uids=[my_uid + 1],
                upstream_scheme="http",
                allow_insecure_upstream_for_tests=True,
                upstream_transport=httpx.ASGITransport(app=upstream_app),
            )
            srv2 = uvicorn.Server(
                create_unix_uvicorn_config(agent_app_denied, sock_denied, log_level="error")
            )
            srv2.install_signal_handlers = lambda: None  # type: ignore[method-assign]
            t2 = threading.Thread(target=srv2.run, daemon=True)
            t2.start()
            deadline2 = time.monotonic() + 5.0
            while not srv2.started and t2.is_alive() and time.monotonic() < deadline2:
                time.sleep(0.01)
            assert srv2.started, "uvicorn failed to start on denied unix socket"
            try:
                c2 = ValetClient(
                    session_token=token,
                    socket_path=sock_denied,
                    base_url="http://localhost",
                )
                r_denied = await c2.request("GET", "stripe", "/v1/charges")
                assert r_denied.status_code == 403
            finally:
                srv2.should_exit = True
                t2.join(timeout=3.0)
        finally:
            server.should_exit = True
            t1.join(timeout=3.0)


async def test_isolated_mode_empty_uids_denies_all_and_refuses_tcp_without_container_mode(
    tmp_path: Path,
) -> None:
    import pytest

    from valet.daemon import DaemonError, build_daemon_agent_app

    # Isolated mode over TCP (no socket_path) without container_mode=True must fail
    tcp_cfg = DaemonConfig(
        mode="isolated",
        socket_path=None,
        container_mode=False,
        allowed_uids=[1001],
        policy_path=str(tmp_path / "policy.yaml"),
    )
    with pytest.raises(DaemonError, match="container_mode"):
        build_daemon_agent_app(
            dcfg=tcp_cfg,
            policy=_make_policy(),
            vault=_make_vault(tmp_path),
            session_token="tok",
        )

    # Isolated mode with empty allowed_uids (and not container_mode) denies everyone
    empty_uid_cfg = DaemonConfig(
        mode="isolated",
        socket_path=str(tmp_path / "valet.sock"),
        container_mode=False,
        allowed_uids=[],
        policy_path=str(tmp_path / "policy.yaml"),
    )
    app = build_daemon_agent_app(
        dcfg=empty_uid_cfg,
        policy=_make_policy(),
        vault=_make_vault(tmp_path),
        session_token="tok",
        peer_cred_resolver=lambda _s: PeerCredentials(uid=1001, gid=1001),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8443"
    ) as client:
        r = await client.get("/stripe/v1/charges", headers={"X-Broker-Token": "tok"})
        assert r.status_code == 403


async def test_container_mode_allows_valet_host_header_over_tcp(tmp_path: Path) -> None:
    from valet.daemon import build_daemon_agent_app

    async def ok(_req: Request) -> JSONResponse:
        return JSONResponse({"ok": True})

    upstream_app = Starlette(routes=[Route("/v1/charges", ok, methods=["GET"])])
    dcfg = DaemonConfig(
        mode="isolated",
        container_mode=True,
        socket_path=None,
        policy_path=str(tmp_path / "policy.yaml"),
    )
    app = build_daemon_agent_app(
        dcfg=dcfg,
        policy=_make_policy(),
        vault=_make_vault(tmp_path),
        session_token="tok",
        upstream_scheme="http",
        allow_insecure_upstream_for_tests=True,
        upstream_transport=httpx.ASGITransport(app=upstream_app),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://valet:8443"
    ) as client:
        r = await client.get("/stripe/v1/charges", headers={"X-Broker-Token": "tok"})
        assert r.status_code == 200

        # Unknown Host header in container mode must still get 403
        r_bad_host = await client.get(
            "/stripe/v1/charges",
            headers={"X-Broker-Token": "tok", "Host": "evil.com"},
        )
        assert r_bad_host.status_code == 403

        r_other = await client.get(
            "/stripe/v1/charges",
            headers={"X-Broker-Token": "tok", "Host": "other-service:8443"},
        )
        assert r_other.status_code == 403

    # Wildcard in allowed_host_headers must be rejected
    with pytest.raises(ValueError, match="wildcard"):
        create_agent_app(
            policy=_make_policy(),
            vault=_make_vault(tmp_path),
            session_token="tok",
            allowed_host_headers=frozenset({"*.valet"}),
        )


def test_plain_cli_refuses_in_isolated_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from typer.testing import CliRunner

    from valet import cli

    daemon_cfg = tmp_path / "daemon.yaml"
    daemon_cfg.write_text("version: 1\nmode: isolated\n", encoding="utf-8")

    # Env var alone does NOT control mode; daemon config file does
    monkeypatch.setenv("VALET_MODE", "dev")
    monkeypatch.setattr(cli, "_default_daemon_config_path", lambda: daemon_cfg)

    runner = CliRunner()
    for cmd in (["add", "stripe"], ["remove", "stripe"], ["serve"]):
        res = runner.invoke(cli.app, cmd)
        assert res.exit_code != 0
        assert "valet admin" in res.output or "valetd" in res.output
        assert str(daemon_cfg) in res.output
        assert "isolated" in res.output

    # Ensure no --config option exists on plain CLI commands
    for cmd_info in cli.app.registered_commands:
        if cmd_info.callback is not None:
            import inspect

            sig = inspect.signature(cmd_info.callback)
            assert "config" not in sig.parameters
            assert "config_file" not in sig.parameters


def test_valetd_refuses_to_start_without_valid_daemon_config(tmp_path: Path) -> None:
    from typer.testing import CliRunner

    from valet import cli
    from valet.daemon import daemon_app

    runner = CliRunner()
    help_res = runner.invoke(cli.app, ["--help"])
    assert help_res.exit_code == 0
    assert "valet" in help_res.output

    missing_cfg = tmp_path / "missing_daemon.yaml"
    res = runner.invoke(daemon_app, ["--config", str(missing_cfg)])
    assert res.exit_code != 0
    assert "daemon config" in res.output.lower() or "failed" in res.output.lower()


def _setup_legacy_vault_and_daemon_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, legacy_secret: str
) -> tuple[Path, Path, str]:
    import os

    passphrase = "test-vault-passphrase"
    xdg = tmp_path / "xdg"
    monkeypatch.setenv("XDG_DATA_HOME", str(xdg))
    vault_path = xdg / "valet" / "vault.enc"

    backend = EncryptedFileBackend(
        vault_path=vault_path,
        passphrase_provider=lambda _confirm: passphrase,
    )
    backend._write_secrets({"stripe": legacy_secret}, os.urandom(16), 1)

    pass_file = tmp_path / "vault_passphrase"
    pass_file.write_text(f"{passphrase}\n", encoding="utf-8")
    os.chmod(pass_file, 0o400)

    policy_path = tmp_path / "policy.yaml"
    policy_path.write_text(
        """version: 1
strict: false
aliases:
  stripe:
    allowed_hosts:
      - api.stripe.com
    inject:
      type: header
      name: Authorization
      format: "Bearer {secret}"
""",
        encoding="utf-8",
    )

    daemon_cfg = tmp_path / "daemon.yaml"
    monkeypatch.setenv("VALET_DAEMON_CONFIG", str(daemon_cfg))
    daemon_cfg.write_text(
        f"""version: 1
mode: dev
container_mode: true
strict: false
policy_path: "{policy_path}"
token_file: "{tmp_path / "session.token"}"
audit_log: "{tmp_path / "audit.jsonl"}"
vault_passphrase_file: "{pass_file}"
""",
        encoding="utf-8",
    )
    return vault_path, daemon_cfg, passphrase


def _invoke_valetd(
    daemon_cfg: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[object, bool]:
    from typer.testing import CliRunner

    from valet import daemon as daemon_module

    started: list[bool] = []

    def fake_server_run(self: object, *args: object, **kwargs: object) -> None:
        started.append(True)

    monkeypatch.setattr(daemon_module.uvicorn.Server, "run", fake_server_run)
    res = CliRunner().invoke(daemon_module.daemon_app, ["--config", str(daemon_cfg)])
    return res, bool(started)


def _cli_vault_for(vault_path: Path, passphrase: str) -> Vault:
    return Vault(
        backend=EncryptedFileBackend(
            vault_path=vault_path,
            passphrase_provider=lambda _confirm: passphrase,
        )
    )


def test_valetd_refuses_legacy_secret_until_admin_replaces_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from typer.testing import CliRunner

    from valet import cli

    old_secret = "old!"
    assert len(old_secret.encode("utf-8")) == 4
    vault_path, daemon_cfg, passphrase = _setup_legacy_vault_and_daemon_config(
        tmp_path, monkeypatch, old_secret
    )

    refused, started = _invoke_valetd(daemon_cfg, monkeypatch)
    assert refused.exit_code != 0  # type: ignore[attr-defined]
    assert not started
    assert old_secret not in refused.output  # type: ignore[attr-defined]
    assert "8 bytes" in refused.output  # type: ignore[attr-defined]

    replacement = "replacement-secret-123"
    monkeypatch.setattr(cli, "_get_vault", lambda: _cli_vault_for(vault_path, passphrase))
    monkeypatch.setattr(cli, "_stdin_is_tty", lambda: True)
    monkeypatch.setattr(cli.getpass, "getpass", lambda _prompt: replacement)
    add_res = CliRunner().invoke(cli.app, ["admin", "add", "stripe"])
    assert add_res.exit_code == 0
    assert old_secret not in add_res.output
    assert replacement not in add_res.output
    assert _cli_vault_for(vault_path, passphrase).retrieve("stripe") == replacement

    started_res, started_after = _invoke_valetd(daemon_cfg, monkeypatch)
    assert started_res.exit_code == 0  # type: ignore[attr-defined]
    assert started_after
    assert old_secret not in started_res.output  # type: ignore[attr-defined]


def test_valetd_refuses_legacy_secret_until_admin_removes_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from typer.testing import CliRunner

    from valet import cli

    old_secret = "old!"
    assert len(old_secret.encode("utf-8")) == 4
    vault_path, daemon_cfg, passphrase = _setup_legacy_vault_and_daemon_config(
        tmp_path, monkeypatch, old_secret
    )

    refused, started = _invoke_valetd(daemon_cfg, monkeypatch)
    assert refused.exit_code != 0  # type: ignore[attr-defined]
    assert not started
    assert old_secret not in refused.output  # type: ignore[attr-defined]
    assert "8 bytes" in refused.output  # type: ignore[attr-defined]

    monkeypatch.setattr(cli, "_get_vault", lambda: _cli_vault_for(vault_path, passphrase))
    remove_res = CliRunner().invoke(cli.app, ["admin", "remove", "stripe"])
    assert remove_res.exit_code == 0
    assert old_secret not in remove_res.output
    assert _cli_vault_for(vault_path, passphrase).list_aliases() == []

    started_res, started_after = _invoke_valetd(daemon_cfg, monkeypatch)
    assert started_res.exit_code == 0  # type: ignore[attr-defined]
    assert started_after
    assert old_secret not in started_res.output  # type: ignore[attr-defined]


def test_host_daemon_config_allows_vault_passphrase_file(tmp_path: Path) -> None:
    cfg_path = tmp_path / "daemon.yaml"
    cfg_path.write_text(
        f"""version: 1
mode: isolated
strict: true
socket_path: /run/valet/valet.sock
allowed_gids: [1001]
policy_path: /etc/valet/policy.yaml
token_file: /run/valet/session.token
audit_log: /var/lib/valet/audit.jsonl
vault_passphrase_file: {tmp_path / "vault_passphrase"}
""",
        encoding="utf-8",
    )
    cfg = load_daemon_config(cfg_path)
    assert cfg.container_mode is False
    assert cfg.vault_passphrase_file == str(tmp_path / "vault_passphrase")


def test_systemd_listen_fd_accepts_matching_socket_and_rejects_mismatch(tmp_path: Path) -> None:
    import os
    import subprocess
    import sys

    script = """
import os
import socket
import sys
from pathlib import Path
from valet.daemon import DaemonError, _systemd_listen_fd

sock_path, bad_path = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(sock_path)
s.listen()
if s.fileno() != 3:
    os.dup2(s.fileno(), 3)
os.environ["LISTEN_PID"] = str(os.getpid())
os.environ["LISTEN_FDS"] = "1"
assert _systemd_listen_fd(Path(sock_path)) == 3
try:
    _systemd_listen_fd(Path(bad_path))
except DaemonError:
    print("ok")
else:
    raise SystemExit("expected mismatch rejection")
"""
    import shutil
    import tempfile

    short_dir = Path(tempfile.mkdtemp(prefix="valet_fd_", dir="/tmp"))
    try:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent / "src")
        res = subprocess.run(
            [
                sys.executable,
                "-c",
                script,
                str(short_dir / "valet.sock"),
                str(short_dir / "other.sock"),
            ],
            check=True,
            capture_output=True,
            text=True,
            env=env,
        )
    finally:
        shutil.rmtree(short_dir, ignore_errors=True)
    assert res.stdout.strip() == "ok"


async def test_allowed_gids_accepts_supplementary_group_membership(tmp_path: Path) -> None:
    from valet.daemon import build_daemon_agent_app

    async def ok(_req: Request) -> JSONResponse:
        return JSONResponse({"ok": True})

    upstream_app = Starlette(routes=[Route("/v1/charges", ok, methods=["GET"])])
    token = generate_session_token()
    dcfg = DaemonConfig(
        mode="isolated",
        socket_path=str(tmp_path / "valet.sock"),
        allowed_gids=[2001],
        policy_path=str(tmp_path / "policy.yaml"),
        token_file=str(tmp_path / "session.token"),
    )
    app = build_daemon_agent_app(
        dcfg=dcfg,
        policy=_make_policy(),
        vault=_make_vault(tmp_path),
        session_token=token,
        peer_cred_resolver=lambda _s: PeerCredentials(
            uid=1001, gid=1001, gids=frozenset({1001, 2001})
        ),
        upstream_scheme="http",
        allow_insecure_upstream_for_tests=True,
        upstream_transport=httpx.ASGITransport(app=upstream_app),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8443"
    ) as client:
        r = await client.get("/stripe/v1/charges", headers={"X-Broker-Token": token})
    assert r.status_code == 200


def test_agent_routes_have_no_admin_routes_and_admin_socket_0600(tmp_path: Path) -> None:
    import os
    import stat

    from valet.auth import set_unix_socket_permissions

    agent_app = create_agent_app(
        policy=_make_policy(),
        vault=_make_vault(tmp_path),
        session_token="tok",
    )
    paths = [getattr(r, "path", "") for r in agent_app.routes]
    assert not any("admin" in p.lower() for p in paths)

    # Admin socket permissions helper enforces 0600
    admin_sock = tmp_path / "admin.sock"
    admin_sock.touch()
    set_unix_socket_permissions(admin_sock, 0o600)
    assert stat.S_IMODE(os.stat(admin_sock).st_mode) == 0o600


async def test_client_does_not_import_vault_and_handles_unreachable_daemon(
    tmp_path: Path,
) -> None:
    import ast

    import pytest

    from valet.client import ValetClientError

    client_src = Path("src/valet/client.py").read_text(encoding="utf-8")
    tree = ast.parse(client_src)
    imported_modules: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported_modules.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_modules.append(node.module)
    assert not any("vault" in m for m in imported_modules)

    client = ValetClient(
        session_token="tok",
        socket_path=tmp_path / "nonexistent.sock",
        base_url="http://localhost",
    )
    with pytest.raises(ValetClientError, match="unreachable"):
        await client.request("GET", "stripe", "/v1/charges")


def test_write_session_token_preserves_setgid_and_accepts_gid(
    tmp_path: Path, monkeypatch: object
) -> None:
    import os
    import stat

    import pytest

    from valet.auth import set_unix_socket_permissions, write_session_token

    run_dir = tmp_path / "run_valet"
    run_dir.mkdir(mode=0o750)
    os.chmod(run_dir, 0o2750)
    real_setgid_supported = bool(os.stat(run_dir).st_mode & stat.S_ISGID)

    tok_path = write_session_token(
        "tok_test_12345",
        path=run_dir / "session.token",
        mode=0o640,
        gid=os.getgid(),
    )
    assert stat.S_IMODE(os.stat(tok_path).st_mode) == 0o640
    if real_setgid_supported:
        assert stat.S_IMODE(os.stat(run_dir).st_mode) == 0o2750
        write_session_token(
            "tok_test_67890",
            path=run_dir / "session.token",
            mode=0o640,
            gid=os.getgid(),
        )
        assert stat.S_IMODE(os.stat(run_dir).st_mode) == 0o2750

    # Also verify via monkeypatch (for environments where S_ISGID is stripped, e.g. macOS sandbox)
    assert isinstance(monkeypatch, pytest.MonkeyPatch)
    chmod_calls: list[tuple[Path, int]] = []
    real_stat = os.stat
    real_chmod = os.chmod

    def _fake_stat(p: object, *args: object, **kwargs: object) -> os.stat_result:
        st = real_stat(p, *args, **kwargs)  # type: ignore[arg-type]
        if Path(str(p)) == run_dir:
            vals = list(st)
            vals[0] = st.st_mode | stat.S_ISGID
            return os.stat_result(vals)
        return st

    def _fake_chmod(p: object, mode: int, *args: object, **kwargs: object) -> None:
        chmod_calls.append((Path(str(p)), mode))
        real_chmod(p, mode, *args, **kwargs)  # type: ignore[arg-type]

    os.chmod(run_dir, 0o700)
    monkeypatch.setattr(os, "stat", _fake_stat)
    monkeypatch.setattr(os, "chmod", _fake_chmod)
    write_session_token("tok_test_67890", path=run_dir / "session.token", mode=0o640)
    assert (run_dir, 0o2750) in chmod_calls

    sock_path = run_dir / "valet.sock"
    sock_path.touch()
    set_unix_socket_permissions(sock_path, 0o660, gid=os.getgid())
    assert stat.S_IMODE(os.stat(sock_path).st_mode) == 0o660
    assert os.stat(sock_path).st_gid == os.getgid()

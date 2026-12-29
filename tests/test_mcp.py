"""Tests for refactored MCP server talking to valetd over its socket (fail-closed)."""

from __future__ import annotations

import ast
import os
import stat
import sys
import tempfile
import threading
import time
from pathlib import Path

import httpx
import pytest
from examples.mcp_server import tool_http_request, tool_run
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from valet.audit import AuditLogger
from valet.auth import generate_session_token
from valet.config import DaemonConfig, PolicyConfig
from valet.daemon import (
    DaemonError,
    create_agent_app,
    create_unix_uvicorn_config,
    verify_isolated_file_permissions,
)
from valet.vault import EncryptedFileBackend, Vault

_FAKE_SECRET = "sk_test_FAKE_mcp_secret_888999"


def _make_vault(tmp_path: Path) -> Vault:
    v = Vault(
        backend=EncryptedFileBackend(
            vault_path=tmp_path / "vault.enc",
            passphrase_provider=lambda _c: "test-pw",
        )
    )
    v.store("stripe", _FAKE_SECRET)
    return v


def test_mcp_server_never_imports_vault_or_execwrap() -> None:
    src = Path("examples/mcp_server.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.append(node.module)
    forbidden = ("vault", "execwrap", "audit", "config")
    for mod in imported:
        assert not any(f in mod for f in forbidden), f"mcp_server.py must not import {mod!r}"


def test_mcp_fails_closed_when_daemon_unreachable(tmp_path: Path) -> None:
    bad_sock = tmp_path / "missing.sock"
    res_http = tool_http_request(
        "stripe",
        "GET",
        "/v1/charges",
        socket_path=bad_sock,
        session_token="tok",
    )
    assert res_http["status"] == 503
    assert "unreachable" in res_http["error"].lower()

    res_run = tool_run(
        "stripe",
        [sys.executable, "-c", "print('should never run')"],
        socket_path=bad_sock,
        session_token="tok",
    )
    assert res_run["exit_code"] == 1
    assert "unreachable" in res_run["error"].lower()
    assert res_run["stdout"] == ""


def test_default_config_sets_strict_true_and_refuses_exec(tmp_path: Path) -> None:
    import uvicorn

    default_policy = PolicyConfig.model_validate(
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
                    "exec": {
                        "env_name": "STRIPE_API_KEY",
                        "allowed_commands": [[sys.executable, "-c"]],
                    },
                }
            },
        }
    )
    assert default_policy.strict is True
    assert DaemonConfig().strict is True

    token = generate_session_token()
    agent_app = create_agent_app(
        policy=default_policy,
        vault=_make_vault(tmp_path),
        session_token=token,
        allowed_uids=[os.getuid()],
    )

    with tempfile.TemporaryDirectory(dir="/tmp", prefix="valet_strict_") as sock_dir:
        os.chmod(sock_dir, 0o700)
        sock_path = Path(sock_dir) / "valet.sock"
        server = uvicorn.Server(create_unix_uvicorn_config(agent_app, sock_path, log_level="error"))
        server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
        t = threading.Thread(target=server.run, daemon=True)
        t.start()
        deadline = time.monotonic() + 5.0
        while not server.started and t.is_alive() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert server.started

        try:
            res = tool_run(
                "stripe",
                [sys.executable, "-c", "print('should be blocked')"],
                socket_path=sock_path,
                session_token=token,
            )
            assert res["exit_code"] == 1
            assert "strict mode" in res["error"].lower()
        finally:
            server.should_exit = True
            t.join(timeout=3.0)


def test_mcp_talks_to_valetd_over_real_unix_socket(tmp_path: Path) -> None:
    import uvicorn

    token = generate_session_token()
    my_uid = os.getuid()
    audit_logger = AuditLogger(log_path=tmp_path / "audit.jsonl")

    async def echo(request: Request) -> JSONResponse:
        return JSONResponse({"auth_seen": request.headers.get("authorization")})

    upstream_app = Starlette(routes=[Route("/v1/charges", echo, methods=["GET"])])
    policy = PolicyConfig.model_validate(
        {
            "version": 1,
            "strict": False,
            "aliases": {
                "stripe": {
                    "allowed_hosts": ["api.stripe.com"],
                    "inject": {
                        "type": "header",
                        "name": "Authorization",
                        "format": "Bearer {secret}",
                    },
                    "exec": {
                        "env_name": "STRIPE_API_KEY",
                        "allowed_commands": [[sys.executable, "-c"]],
                    },
                }
            },
        }
    )

    agent_app = create_agent_app(
        policy=policy,
        vault=_make_vault(tmp_path),
        session_token=token,
        audit_logger=audit_logger,
        allowed_uids=[my_uid],
        strict=False,
        upstream_scheme="http",
        allow_insecure_upstream_for_tests=True,
        upstream_transport=httpx.ASGITransport(app=upstream_app),
    )

    with tempfile.TemporaryDirectory(dir="/tmp", prefix="valet_mcp_") as sock_dir:
        os.chmod(sock_dir, 0o700)
        sock_path = Path(sock_dir) / "valet.sock"
        server = uvicorn.Server(create_unix_uvicorn_config(agent_app, sock_path, log_level="error"))
        server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
        t = threading.Thread(target=server.run, daemon=True)
        t.start()
        deadline = time.monotonic() + 5.0
        while not server.started and t.is_alive() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert server.started

        try:
            r_http = tool_http_request(
                "stripe",
                "GET",
                "/v1/charges",
                socket_path=sock_path,
                session_token=token,
            )
            assert r_http["status"] == 200
            assert _FAKE_SECRET not in r_http["body"]
            assert "[REDACTED:stripe]" in r_http["body"]

            r_run = tool_run(
                "stripe",
                [sys.executable, "-c", "import os; print(os.environ['STRIPE_API_KEY'])"],
                socket_path=sock_path,
                session_token=token,
            )
            assert r_run["exit_code"] == 0
            assert _FAKE_SECRET not in r_run["stdout"]
            assert "[REDACTED:stripe]" in r_run["stdout"]
        finally:
            server.should_exit = True
            t.join(timeout=3.0)


def test_agent_user_cannot_read_vault_or_policy_files(tmp_path: Path) -> None:
    """Verify isolated mode enforces vault/policy permissions excluding the agent UID."""
    valet_dir = tmp_path / "valet_state"
    valet_dir.mkdir(mode=0o700)
    os.chmod(valet_dir, 0o700)

    vault_file = valet_dir / "vault.enc"
    vault_file.write_text("encrypted", encoding="utf-8")
    os.chmod(vault_file, 0o600)

    policy_file = valet_dir / "policy.yaml"
    policy_file.write_text("version: 1\nstrict: true\naliases: {}\n", encoding="utf-8")
    os.chmod(policy_file, 0o600)

    agent_uid = os.getuid() + 1000
    dcfg = DaemonConfig(
        mode="isolated",
        socket_path=str(valet_dir / "valet.sock"),
        allowed_uids=[agent_uid],
        policy_path=str(policy_file),
    )

    # Passes when files are 0600 inside 0700 dir owned by valetd UID (not agent UID)
    verify_isolated_file_permissions(dcfg=dcfg, vault_path=vault_file)

    # If policy or vault is made readable by another user (0644), startup fails closed
    os.chmod(vault_file, 0o644)
    with pytest.raises(DaemonError, match="vault"):
        verify_isolated_file_permissions(dcfg=dcfg, vault_path=vault_file)
    os.chmod(vault_file, 0o600)

    assert stat.S_IMODE(os.stat(vault_file).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(policy_file).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(valet_dir).st_mode) == 0o700


def test_isolated_exec_refuses_without_separate_exec_uid_and_fails_closed_on_drop(
    tmp_path: Path,
) -> None:
    import uvicorn

    token = generate_session_token()
    my_uid = os.getuid()
    policy = PolicyConfig.model_validate(
        {
            "version": 1,
            "strict": False,
            "aliases": {
                "stripe": {
                    "allowed_hosts": ["api.stripe.com"],
                    "inject": {
                        "type": "header",
                        "name": "Authorization",
                        "format": "Bearer {secret}",
                    },
                    "exec": {
                        "env_name": "STRIPE_API_KEY",
                        "allowed_commands": [[sys.executable, "-c"]],
                    },
                }
            },
        }
    )

    # 1. Isolated mode with no exec_uid -> refused (403)
    app_no_uid = create_agent_app(
        policy=policy,
        vault=_make_vault(tmp_path),
        session_token=token,
        allowed_uids=[my_uid],
        strict=False,
        isolated=True,
        exec_uid=None,
    )
    # 2. Isolated mode with exec_uid == daemon uid -> refused (403)
    app_same_uid = create_agent_app(
        policy=policy,
        vault=_make_vault(tmp_path),
        session_token=token,
        allowed_uids=[my_uid],
        strict=False,
        isolated=True,
        exec_uid=my_uid,
    )
    # 3. Isolated mode with different exec_uid when unprivileged -> drop fails closed (403)
    app_drop_fail = create_agent_app(
        policy=policy,
        vault=_make_vault(tmp_path),
        session_token=token,
        allowed_uids=[my_uid],
        strict=False,
        isolated=True,
        exec_uid=65534,
        exec_gid=65534,
    )

    for idx, app in enumerate((app_no_uid, app_same_uid, app_drop_fail)):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix=f"valet_iso_{idx}_") as sock_dir:
            os.chmod(sock_dir, 0o700)
            sock_path = Path(sock_dir) / "valet.sock"
            server = uvicorn.Server(create_unix_uvicorn_config(app, sock_path, log_level="error"))
            server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
            t = threading.Thread(target=server.run, daemon=True)
            t.start()
            deadline = time.monotonic() + 5.0
            while not server.started and t.is_alive() and time.monotonic() < deadline:
                time.sleep(0.01)
            assert server.started
            try:
                res = tool_run(
                    "stripe",
                    [sys.executable, "-c", "print('should not run')"],
                    socket_path=sock_path,
                    session_token=token,
                )
                assert res["exit_code"] == 1
                assert "error" in res
            finally:
                server.should_exit = True
                t.join(timeout=3.0)

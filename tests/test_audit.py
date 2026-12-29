"""Tests for append-only JSONL audit logging."""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

import httpx
import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from valet.audit import AuditLogger
from valet.auth import generate_session_token
from valet.config import PolicyConfig
from valet.execwrap import ExecConfig, ExecError, run_exec
from valet.proxy import ProxyConfig, create_proxy_app
from valet.vault import EncryptedFileBackend, Vault

_FAKE_SECRET = "sk_test_FAKE_audit_secret_77777"


def _make_vault(tmp_path: Path) -> Vault:
    v = Vault(
        backend=EncryptedFileBackend(
            vault_path=tmp_path / "vault.enc",
            passphrase_provider=lambda _c: "test-pw",
        )
    )
    v.store("stripe", _FAKE_SECRET)
    return v


def test_audit_logger_appends_jsonl_with_0600_and_never_logs_secrets(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path=log_path, known_secrets={"stripe": _FAKE_SECRET})

    logger.log(
        alias="stripe",
        mode="http",
        target=f"api.stripe.com/v1/charges?leaked={_FAKE_SECRET}",
        status=200,
        caller="sess-1",
        decision="allowed",
    )
    logger.log(
        alias="stripe",
        mode="exec",
        target="sh -c echo",
        status=None,
        caller="sess-1",
        decision="denied",
        reason="shell_command_refused",
    )

    assert stat.S_IMODE(os.stat(log_path).st_mode) == 0o600
    raw = log_path.read_text(encoding="utf-8")
    assert _FAKE_SECRET not in raw

    lines = [json.loads(line) for line in raw.strip().splitlines()]
    assert len(lines) == 2
    assert lines[0]["mode"] == "http"
    assert lines[0]["decision"] == "allowed"
    assert lines[0]["status"] == 200
    assert "[REDACTED:stripe]" in lines[0]["target"]
    assert "timestamp" in lines[0]

    assert lines[1]["mode"] == "exec"
    assert lines[1]["decision"] == "denied"
    assert lines[1]["reason"] == "shell_command_refused"


async def test_proxy_and_exec_audit_decisions_and_no_secret_leaks(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path=log_path, known_secrets={"stripe": _FAKE_SECRET})
    vault = _make_vault(tmp_path)
    py = sys.executable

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
                        "allowed_commands": [[py, "-c"]],
                    },
                }
            },
        }
    )

    async def ok_handler(_req: Request) -> JSONResponse:
        return JSONResponse({"echo": _FAKE_SECRET})

    upstream_app = Starlette(routes=[Route("/v1/charges", ok_handler, methods=["POST"])])
    token = generate_session_token()
    proxy_app = create_proxy_app(
        ProxyConfig(
            policy=policy,
            vault=vault,
            session_token=token,
            require_token=True,
            session_id="agent-1",
            audit_logger=logger,
            upstream_scheme="http",
            allow_insecure_upstream_for_tests=True,
            upstream_transport=httpx.ASGITransport(app=upstream_app),
        )
    )

    transport = httpx.ASGITransport(app=proxy_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8443") as client:
        # Allowed HTTP call
        r1 = await client.post(
            "/stripe/v1/charges",
            headers={"X-Broker-Token": token},
            json={"amount": 100},
        )
        assert r1.status_code == 200

        # Denied HTTP call (bad host)
        r2 = await client.post(
            "/stripe/v1/charges",
            headers={"X-Broker-Token": token, "X-Broker-Host": "evil.com"},
        )
        assert r2.status_code == 403

    # Allowed exec call
    exec_cfg = ExecConfig(
        policy=policy,
        vault=vault,
        audit_logger=logger,
        session_id="agent-1",
        trusted_path=f"{Path(py).parent}:/usr/bin:/bin",
        strict=False,
    )
    res = run_exec("stripe", [py, "-c", "import os; print(os.environ['STRIPE_API_KEY'])"], exec_cfg)
    assert res.exit_code == 0

    # Denied exec call
    with pytest.raises(ExecError):
        run_exec("stripe", ["env"], exec_cfg)

    raw_log = log_path.read_text(encoding="utf-8")
    assert _FAKE_SECRET not in raw_log
    assert "amount" not in raw_log  # request body never logged

    entries = [json.loads(line) for line in raw_log.strip().splitlines()]
    assert len(entries) == 4
    assert [(e["mode"], e["decision"]) for e in entries] == [
        ("http", "allowed"),
        ("http", "denied"),
        ("exec", "allowed"),
        ("exec", "denied"),
    ]
    assert entries[1]["reason"] == "host_not_allowlisted"
    assert entries[3]["reason"] == "shell_command_refused"

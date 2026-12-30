"""Tests for Phase 7f: strict mode and short-lived token minter hook."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from valet.audit import AuditLogger
from valet.config import DaemonConfig, PolicyConfig
from valet.daemon import DaemonError, validate_strict_mode_startup
from valet.execwrap import ExecConfig, ExecError, run_exec
from valet.minter import GitHubAppMinter
from valet.vault import EncryptedFileBackend, Vault

_FAKE_SECRET = "sk_test_FAKE_strict_secret_1234"


def _make_vault(tmp_path: Path) -> Vault:
    v = Vault(
        backend=EncryptedFileBackend(
            vault_path=tmp_path / "vault.enc",
            passphrase_provider=lambda _c: "test-pw",
        )
    )
    v.store("stripe", _FAKE_SECRET)
    return v


def test_exec_refused_and_audited_in_strict_mode(tmp_path: Path) -> None:
    py = sys.executable
    audit_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path=audit_path)
    policy = PolicyConfig.model_validate(
        {
            "version": 1,
            "strict": True,
            "aliases": {
                "stripe": {
                    "exec": {
                        "env_name": "STRIPE_API_KEY",
                        "allowed_commands": [[py, "-c"]],
                    }
                }
            },
        }
    )
    cfg = ExecConfig(
        policy=policy,
        vault=_make_vault(tmp_path),
        audit_logger=logger,
        trusted_path=f"{Path(py).parent}:/usr/bin:/bin",
    )
    with pytest.raises(ExecError, match="strict mode"):
        run_exec("stripe", [py, "-c", "print('nope')"], cfg)

    entries = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert len(entries) == 1
    assert entries[0]["decision"] == "denied"
    assert entries[0]["reason"] == "strict_mode_exec_disabled"


def test_strict_mode_refuses_dev_mode_and_bad_isolation_perms(
    private_tmp_path: Path,
) -> None:
    tmp_path = private_tmp_path
    policy = PolicyConfig.model_validate({"version": 1, "strict": True, "aliases": {}})
    dev_cfg = DaemonConfig(mode="dev", strict=True, policy_path=str(tmp_path / "policy.yaml"))
    with pytest.raises(DaemonError, match="isolated"):
        validate_strict_mode_startup(dcfg=dev_cfg, policy=policy)

    # Strict via policy.strict=True also refuses dev mode
    dev_cfg_unflagged = DaemonConfig(
        mode="dev", strict=False, policy_path=str(tmp_path / "policy.yaml")
    )
    with pytest.raises(DaemonError, match="isolated"):
        validate_strict_mode_startup(dcfg=dev_cfg_unflagged, policy=policy)

    # Strict mode in isolated mode refuses if vault perms fail 7b check
    state_dir = tmp_path / "state"
    state_dir.mkdir(mode=0o700)
    os.chmod(state_dir, 0o700)
    policy_path = state_dir / "policy.yaml"
    policy_path.write_text("version: 1\nstrict: true\naliases: {}\n", encoding="utf-8")
    os.chmod(policy_path, 0o644)
    vault_path = state_dir / "vault.enc"
    vault_path.write_text("data", encoding="utf-8")
    os.chmod(vault_path, 0o644)  # Too permissive!

    iso_cfg = DaemonConfig(
        mode="isolated",
        strict=True,
        socket_path=str(state_dir / "valet.sock"),
        allowed_uids=[os.getuid() + 1000],
        policy_path=str(policy_path),
    )
    with pytest.raises(DaemonError, match="vault"):
        validate_strict_mode_startup(dcfg=iso_cfg, policy=policy, vault_path=vault_path)


async def test_github_app_minter_reference_provider() -> None:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")

    calls = 0

    async def token_endpoint(request: Request) -> JSONResponse:
        nonlocal calls
        calls += 1
        auth = request.headers.get("authorization", "")
        assert auth.startswith("Bearer ")
        jwt_parts = auth.split(" ", 1)[1].split(".")
        assert len(jwt_parts) == 3
        return JSONResponse(
            {
                "token": "ghs_FAKE_minted_installation_token_123",
                "expires_at": "2099-01-01T00:00:00Z",
            },
            status_code=201,
        )

    mock_gh = Starlette(
        routes=[
            Route(
                "/app/installations/42/access_tokens",
                token_endpoint,
                methods=["POST"],
            )
        ]
    )
    minter = GitHubAppMinter(
        app_id="12345",
        installation_id="42",
        api_base_url="http://api.github.com",
        transport=httpx.ASGITransport(app=mock_gh),
    )

    tok1 = await minter.mint(pem)
    tok2 = await minter.mint(pem)
    assert tok1 == "ghs_FAKE_minted_installation_token_123"
    assert tok2 == tok1
    assert calls == 1  # Cached until near expiry

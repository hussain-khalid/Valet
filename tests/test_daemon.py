"""Tests for Phase 7a: daemon/client split, peer credential check, and admin separation."""

from __future__ import annotations

from pathlib import Path

import httpx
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

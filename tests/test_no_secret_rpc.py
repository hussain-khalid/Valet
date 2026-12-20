"""Tests for Phase 7c: invariant that no RPC ever returns a raw secret or token."""

from __future__ import annotations

import ast
import base64
import logging
import urllib.parse
from pathlib import Path

import httpx
import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from valet.audit import AuditLogger
from valet.auth import PeerCredentials, generate_session_token
from valet.config import PolicyConfig
from valet.daemon import create_admin_app, create_agent_app
from valet.vault import EncryptedFileBackend, Vault

_FAKE_SECRET = "sk_test_FAKE_rpc_invariant_123456"


def _secret_variants(secret: str) -> list[str]:
    raw = secret.encode("utf-8")
    b64 = base64.b64encode(raw).decode("ascii")
    return [
        secret,
        b64,
        b64.rstrip("="),
        base64.urlsafe_b64encode(raw).decode("ascii"),
        raw.hex(),
        raw.hex().upper(),
        urllib.parse.quote(secret, safe=""),
        secret[::-1],
    ]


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


def _assert_no_secret_in_response(resp: httpx.Response, variants: list[str]) -> None:
    body = resp.text
    for v in variants:
        assert v not in body, f"secret variant {v!r} leaked in response body"
        for hk, hv in resp.headers.items():
            assert v not in hk and v not in hv, f"secret variant {v!r} leaked in header {hk}"


async def _exercise_app_routes(
    app: Starlette,
    *,
    token: str | None,
    variants: list[str],
    is_agent: bool,
) -> None:
    routes: list[Route] = []
    for r in app.routes:
        if not isinstance(r, Route):
            raise AssertionError(f"Unsupported route/mount type in app.routes: {type(r).__name__}")
        routes.append(r)
    assert routes, "app must have at least one Route"

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
        base_url="http://127.0.0.1:8443",
    ) as client:
        for route in routes:
            methods = sorted((route.methods or {"GET"}) - {"HEAD", "OPTIONS"})
            target_path = "/stripe/v1/charges" if "{path" in route.path else route.path
            for method in methods:
                headers = {"X-Broker-Token": token} if (is_agent and token) else {}
                # Valid input
                resp_ok = await client.request(method, target_path, headers=headers)
                _assert_no_secret_in_response(resp_ok, variants)

                # Invalid input (bad alias / bad path / malformed body)
                if is_agent:
                    resp_bad = await client.request(
                        method,
                        "/unknown_alias/v1/charges",
                        headers=headers,
                        content=b"\xff\xfe{bad",
                    )
                    _assert_no_secret_in_response(resp_bad, variants)
                    resp_unauth = await client.request(method, target_path)
                    _assert_no_secret_in_response(resp_unauth, variants)
                else:
                    resp_bad = await client.request(method, route.path + "?bad=1")
                    _assert_no_secret_in_response(resp_bad, variants)


async def test_all_agent_and_admin_routes_never_return_secret_variants(tmp_path: Path) -> None:
    token = generate_session_token()
    vault = _make_vault(tmp_path)
    policy = _make_policy()
    variants = _secret_variants(_FAKE_SECRET)

    async def leaky_upstream(request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "raw": _FAKE_SECRET,
                "variants": variants,
                "auth_seen": request.headers.get("authorization"),
            },
            headers={"X-Upstream-Leak": _FAKE_SECRET},
        )

    upstream_app = Starlette(routes=[Route("/v1/charges", leaky_upstream, methods=["GET", "POST"])])
    agent_app = create_agent_app(
        policy=policy,
        vault=vault,
        session_token=token,
        allowed_uids=[1001],
        peer_cred_resolver=lambda _s: PeerCredentials(uid=1001, gid=1001),
        upstream_scheme="http",
        allow_insecure_upstream_for_tests=True,
        upstream_transport=httpx.ASGITransport(app=upstream_app),
    )
    admin_app = create_admin_app(vault=vault, policy=policy)

    await _exercise_app_routes(agent_app, token=token, variants=variants, is_agent=True)
    await _exercise_app_routes(admin_app, token=None, variants=variants, is_agent=False)


async def test_forced_exceptions_leak_no_secret_and_no_stack_trace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = generate_session_token()
    vault = _make_vault(tmp_path)
    policy = _make_policy()
    variants = _secret_variants(_FAKE_SECRET)

    async def boom(_request: Request) -> JSONResponse:
        raise RuntimeError(f"upstream crash with {_FAKE_SECRET}")

    upstream_app = Starlette(routes=[Route("/v1/charges", boom, methods=["GET"])])
    agent_app = create_agent_app(
        policy=policy,
        vault=vault,
        session_token=token,
        allowed_uids=[1001],
        peer_cred_resolver=lambda _s: PeerCredentials(uid=1001, gid=1001),
        upstream_scheme="http",
        allow_insecure_upstream_for_tests=True,
        upstream_transport=httpx.ASGITransport(app=upstream_app),
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=agent_app, raise_app_exceptions=False),
        base_url="http://127.0.0.1:8443",
    ) as client:
        r = await client.get("/stripe/v1/charges", headers={"X-Broker-Token": token})
        assert r.status_code >= 500
        _assert_no_secret_in_response(r, variants)
        assert "Traceback" not in r.text

    # Also force an internal vault exception during proxy handling
    def _boom_retrieve(_alias: str) -> str:
        raise RuntimeError(f"vault failure {_FAKE_SECRET}")

    monkeypatch.setattr(vault, "retrieve", _boom_retrieve)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=agent_app, raise_app_exceptions=False),
        base_url="http://127.0.0.1:8443",
    ) as client:
        r2 = await client.get("/stripe/v1/charges", headers={"X-Broker-Token": token})
        assert r2.status_code == 500
        _assert_no_secret_in_response(r2, variants)
        assert "Traceback" not in r2.text


async def test_server_logs_never_record_session_token_or_secrets(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    token = generate_session_token()
    vault = _make_vault(tmp_path)
    policy = _make_policy()
    audit_logger = AuditLogger(
        log_path=tmp_path / "audit.jsonl", known_secrets={"stripe": _FAKE_SECRET}
    )

    async def ok(_req: Request) -> JSONResponse:
        return JSONResponse({"ok": _FAKE_SECRET})

    upstream_app = Starlette(routes=[Route("/v1/charges", ok, methods=["GET"])])
    agent_app = create_agent_app(
        policy=policy,
        vault=vault,
        session_token=token,
        audit_logger=audit_logger,
        allowed_uids=[1001],
        peer_cred_resolver=lambda _s: PeerCredentials(uid=1001, gid=1001),
        upstream_scheme="http",
        allow_insecure_upstream_for_tests=True,
        upstream_transport=httpx.ASGITransport(app=upstream_app),
    )

    with caplog.at_level(logging.DEBUG):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=agent_app),
            base_url="http://127.0.0.1:8443",
        ) as client:
            r = await client.get("/stripe/v1/charges", headers={"X-Broker-Token": token})
            assert r.status_code == 200

    all_logs = "\n".join(rec.getMessage() for rec in caplog.records)
    assert token not in all_logs
    for v in _secret_variants(_FAKE_SECRET):
        assert v not in all_logs


def test_lint_no_route_handler_returns_vault_retrieve() -> None:
    """Fail if any route handler in proxy.py or daemon.py returns vault.retrieve* directly."""
    for src_file in (Path("src/valet/proxy.py"), Path("src/valet/daemon.py")):
        tree = ast.parse(src_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                # Check if any Return statement references retrieve / retrieve_all
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Return) and sub.value is not None:
                        ret_src = ast.unparse(sub.value)
                        assert "retrieve" not in ret_src, (
                            f"{src_file}:{sub.lineno} returns vault.retrieve* result: {ret_src}"
                        )


async def test_deliberately_leaky_debug_route_fails_invariant(tmp_path: Path) -> None:
    vault = _make_vault(tmp_path)
    variants = _secret_variants(_FAKE_SECRET)

    async def leaky_debug(_req: Request) -> JSONResponse:
        return JSONResponse({"debug_secret": vault.retrieve("stripe")})

    leaky_app = Starlette(routes=[Route("/debug/secret", leaky_debug, methods=["GET"])])
    with pytest.raises(AssertionError, match="leaked"):
        await _exercise_app_routes(leaky_app, token=None, variants=variants, is_agent=False)


async def test_route_enumeration_rejects_unknown_mount_type() -> None:
    from starlette.routing import Mount

    mounted = Starlette(routes=[Mount("/sub", app=Starlette())])
    with pytest.raises(AssertionError, match="Unsupported route/mount type"):
        await _exercise_app_routes(mounted, token=None, variants=[_FAKE_SECRET], is_agent=False)


async def test_real_daemon_output_never_contains_token_or_secret(
    tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    import socket
    import threading
    import time

    import uvicorn

    from valet.daemon import create_agent_app

    token = generate_session_token()
    vault = _make_vault(tmp_path)
    policy = _make_policy()
    variants = _secret_variants(_FAKE_SECRET)

    async def ok(_req: Request) -> JSONResponse:
        return JSONResponse({"ok": _FAKE_SECRET})

    upstream_app = Starlette(routes=[Route("/v1/charges", ok, methods=["GET"])])
    agent_app = create_agent_app(
        policy=policy,
        vault=vault,
        session_token=token,
        upstream_scheme="http",
        allow_insecure_upstream_for_tests=True,
        upstream_transport=httpx.ASGITransport(app=upstream_app),
    )

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

    ucfg = uvicorn.Config(
        agent_app, host="127.0.0.1", port=port, access_log=False, log_level="warning"
    )
    server = uvicorn.Server(ucfg)
    server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    deadline = time.monotonic() + 5.0
    while not server.started and t.is_alive() and time.monotonic() < deadline:
        time.sleep(0.01)
    assert server.started

    try:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}") as client:
            r = await client.get("/stripe/v1/charges", headers={"X-Broker-Token": token})
            assert r.status_code == 200
    finally:
        server.should_exit = True
        t.join(timeout=3.0)

    captured = capfd.readouterr()
    combined = captured.out + "\n" + captured.err
    assert token not in combined
    for v in variants:
        assert v not in combined

"""Tests for HTTP egress proxy and session token auth."""

from __future__ import annotations

import asyncio
import base64
import gzip
import json
import os
import stat
import zlib
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response, StreamingResponse
from starlette.routing import Route

from valet import scrubber as scrubber_module
from valet.audit import AuditLogger
from valet.auth import generate_session_token, write_session_token
from valet.config import PolicyConfig
from valet.proxy import ProxyConfig, create_proxy_app
from valet.vault import EncryptedFileBackend, Vault

_FAKE_SECRET = "sk_test_FAKE_proxy_secret_987654"


def _make_upstream_app(captured_headers: list[dict[str, str]]) -> Starlette:
    async def echo(request: Request) -> JSONResponse:
        captured_headers.append(dict(request.headers))
        return JSONResponse(
            {
                "auth": request.headers.get("authorization"),
                "leaked_secret": _FAKE_SECRET,
                "host": request.headers.get("host"),
            },
            headers={"X-Debug-Echo": f"Bearer {_FAKE_SECRET}"},
        )

    async def redirect_evil(request: Request) -> RedirectResponse:
        captured_headers.append(dict(request.headers))
        return RedirectResponse("https://evil.example.com/steal", status_code=302)

    async def redirect_same(request: Request) -> RedirectResponse:
        captured_headers.append(dict(request.headers))
        return RedirectResponse("/landed", status_code=302)

    async def landed(request: Request) -> JSONResponse:
        captured_headers.append(dict(request.headers))
        return JSONResponse({"auth_after_redirect": request.headers.get("authorization")})

    async def sse_stream(request: Request) -> StreamingResponse:
        captured_headers.append(dict(request.headers))

        async def _events() -> AsyncIterator[bytes]:
            mid = len(_FAKE_SECRET) // 2
            yield f"data: part1 {_FAKE_SECRET[:mid]}".encode()
            await asyncio.sleep(0.01)
            yield f"{_FAKE_SECRET[mid:]} end\n\n".encode()
            yield b"data: second event ok\n\n"

        return StreamingResponse(_events(), media_type="text/event-stream")

    return Starlette(
        routes=[
            Route("/v1/echo", echo, methods=["GET", "POST"]),
            Route("/redirect-evil", redirect_evil, methods=["GET"]),
            Route("/redirect-same", redirect_same, methods=["GET"]),
            Route("/landed", landed, methods=["GET"]),
            Route("/events", sse_stream, methods=["GET"]),
        ]
    )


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


def _make_vault(tmp_path: Path, secret: str = _FAKE_SECRET) -> Vault:
    v = Vault(
        backend=EncryptedFileBackend(
            vault_path=tmp_path / "vault.enc",
            passphrase_provider=lambda _c: "test-pw",
        )
    )
    v.store("stripe", secret)
    return v


def _make_ordinary_response_body() -> bytes:
    raw_blob = bytes((i * 37 + 11) % 256 for i in range(240))
    b64_std = base64.b64encode(raw_blob).decode("ascii")
    b64_url = base64.urlsafe_b64encode(raw_blob).decode("ascii")
    records = [
        {"id": i, "name": f"Ordinary record {i}", "active": i % 2 == 0} for i in range(80)
    ]
    json_doc = json.dumps(
        {
            "status": "ok",
            "records": records,
            "csrf_token": "Zx9Qw2Er7Ty4Ui6Op1As3Df5Gh8Jk0Lm",
            "request_id": "550e8400-e29b-41d4-a716-446655440000",
        },
        indent=2,
    )
    rows = "".join(
        f"<tr><td>{i}</td><td>Ordinary row {i}</td><td>ok</td></tr>" for i in range(80)
    )
    html_doc = (
        "<!DOCTYPE html><html><head><meta charset='utf-8'><title>Ordinary page</title>"
        "<style>.row { padding: 4px; color: #333; }</style></head>"
        f"<body><h1>Report</h1><table>{rows}</table>"
        f"<script>window.__B64_STD__ = {json.dumps(b64_std)};"
        f"window.__B64_URL__ = {json.dumps(b64_url)};</script></body></html>"
    )
    return f"{json_doc}\n{html_doc}\n".encode()


def test_write_session_token_permissions(tmp_path: Path) -> None:
    token = generate_session_token()
    token_path = write_session_token(token, path=tmp_path / "session.token")
    assert token_path.read_text(encoding="utf-8").strip() == token
    assert stat.S_IMODE(os.stat(token_path).st_mode) == 0o600


async def test_proxy_auth_injection_scrubbing_redirects_and_sse(tmp_path: Path) -> None:
    captured: list[dict[str, str]] = []
    upstream_app = _make_upstream_app(captured)
    token = generate_session_token()
    audit_logger = AuditLogger(log_path=tmp_path / "audit.jsonl")

    proxy_app = create_proxy_app(
        ProxyConfig(
            policy=_make_policy(),
            vault=_make_vault(tmp_path),
            session_token=token,
            require_token=True,
            audit_logger=audit_logger,
            max_request_bytes=1024,
            upstream_scheme="http",
            allow_insecure_upstream_for_tests=True,
            upstream_transport=httpx.ASGITransport(app=upstream_app),
        )
    )

    transport = httpx.ASGITransport(app=proxy_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8443") as client:
        # 1. Missing or wrong session token -> 401
        r_no_tok = await client.get("/stripe/v1/echo")
        assert r_no_tok.status_code == 401

        r_bad_tok = await client.get(
            "/stripe/v1/echo", headers={"X-Broker-Token": "wrong-token"}
        )
        assert r_bad_tok.status_code == 401

        # 2. Unknown alias -> 404
        r_unknown = await client.get(
            "/unknown/v1/echo", headers={"X-Broker-Token": token}
        )
        assert r_unknown.status_code == 404

        # 3. Non-allowlisted X-Broker-Host -> 403
        r_bad_host = await client.get(
            "/stripe/v1/echo",
            headers={"X-Broker-Token": token, "X-Broker-Host": "evil.com"},
        )
        assert r_bad_host.status_code == 403

        # 4. Agent-supplied Authorization is overwritten; response & headers scrubbed
        captured.clear()
        r_ok = await client.get(
            "/stripe/v1/echo",
            headers={
                "X-Broker-Token": token,
                "Authorization": "Bearer agent-spoofed-key",
                "Proxy-Authorization": "Basic abc",
            },
        )
        assert r_ok.status_code == 200
        assert captured[-1]["authorization"] == f"Bearer {_FAKE_SECRET}"
        assert "proxy-authorization" not in captured[-1]
        # Secret in response body AND response header must be scrubbed
        assert _FAKE_SECRET not in r_ok.text
        assert "[REDACTED:stripe]" in r_ok.text
        assert _FAKE_SECRET not in r_ok.headers.get("x-debug-echo", "")
        assert "[REDACTED:stripe]" in r_ok.headers.get("x-debug-echo", "")

        # 5. Redirect to non-allowlisted host is blocked (403) and does not follow
        captured.clear()
        r_redir_evil = await client.get(
            "/stripe/redirect-evil", headers={"X-Broker-Token": token}
        )
        assert r_redir_evil.status_code == 403
        assert len(captured) == 1  # Never contacted evil.example.com

        # 6. Redirect to same allowlisted host strips injected Authorization header
        captured.clear()
        r_redir_same = await client.get(
            "/stripe/redirect-same", headers={"X-Broker-Token": token}
        )
        assert r_redir_same.status_code == 200
        assert len(captured) == 2
        assert captured[0]["authorization"] == f"Bearer {_FAKE_SECRET}"
        assert "authorization" not in captured[1]
        assert r_redir_same.json()["auth_after_redirect"] is None

        # 7. SSE streaming works and scrubs secrets split across chunks
        chunks: list[str] = []
        async with client.stream(
            "GET", "/stripe/events", headers={"X-Broker-Token": token}
        ) as sse_resp:
            assert sse_resp.status_code == 200
            async for text_chunk in sse_resp.aiter_text():
                chunks.append(text_chunk)
        full_sse = "".join(chunks)
        assert _FAKE_SECRET not in full_sse
        assert "data: part1 [REDACTED:stripe] end" in full_sse
        assert "data: second event ok" in full_sse

        # 8. Request body size limit enforced (413)
        r_big = await client.post(
            "/stripe/v1/echo",
            headers={"X-Broker-Token": token},
            content=b"x" * 2048,
        )
        assert r_big.status_code == 413


async def test_proxy_preserves_large_ordinary_response_with_8byte_secret_entropy_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(scrubber_module, "_is_high_entropy_token", lambda _token: False)
    secret = "8bytes!!"
    body = _make_ordinary_response_body()
    assert len(body) > 10_000

    async def ordinary(_request: Request) -> Response:
        return Response(content=body, media_type="application/json")

    upstream_app = Starlette(routes=[Route("/v1/ordinary", ordinary, methods=["GET"])])
    token = generate_session_token()
    proxy_app = create_proxy_app(
        ProxyConfig(
            policy=_make_policy(),
            vault=_make_vault(tmp_path, secret),
            session_token=token,
            require_token=True,
            upstream_scheme="http",
            allow_insecure_upstream_for_tests=True,
            upstream_transport=httpx.ASGITransport(app=upstream_app),
        )
    )

    transport = httpx.ASGITransport(app=proxy_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8443") as client:
        r = await client.get("/stripe/v1/ordinary", headers={"X-Broker-Token": token})
    assert r.status_code == 200
    assert r.content == body


async def test_proxy_refuses_legacy_short_secret(tmp_path: Path) -> None:
    backend = EncryptedFileBackend(
        vault_path=tmp_path / "vault.enc",
        passphrase_provider=lambda _c: "test-pw",
    )
    backend._write_secrets({"stripe": "short_7"}, os.urandom(16), 1)
    vault = Vault(backend=backend)

    captured: list[dict[str, str]] = []

    async def echo(request: Request) -> JSONResponse:
        captured.append(dict(request.headers))
        return JSONResponse({"ok": True})

    upstream_app = Starlette(routes=[Route("/v1/echo", echo, methods=["GET"])])
    token = generate_session_token()
    proxy_app = create_proxy_app(
        ProxyConfig(
            policy=_make_policy(),
            vault=vault,
            session_token=token,
            require_token=True,
            upstream_scheme="http",
            allow_insecure_upstream_for_tests=True,
            upstream_transport=httpx.ASGITransport(app=upstream_app),
        )
    )

    transport = httpx.ASGITransport(app=proxy_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8443") as client:
        r = await client.get("/stripe/v1/echo", headers={"X-Broker-Token": token})
    assert r.status_code == 503
    assert "vault unavailable" in r.text
    assert captured == []


async def test_proxy_decompresses_compressed_upstream_and_drops_encoding_headers(
    tmp_path: Path,
) -> None:
    captured: list[dict[str, str]] = []

    async def compressed_gzip(request: Request) -> Response:
        captured.append(dict(request.headers))
        payload = gzip.compress(f'{{"secret": "{_FAKE_SECRET}"}}'.encode())
        return Response(
            content=payload,
            media_type="application/json",
            headers={"Content-Encoding": "gzip", "Content-Length": str(len(payload))},
        )

    async def compressed_raw_deflate(request: Request) -> Response:
        captured.append(dict(request.headers))
        comp = zlib.compressobj(wbits=-zlib.MAX_WBITS)
        payload = comp.compress(f'{{"secret": "{_FAKE_SECRET}"}}'.encode()) + comp.flush()
        return Response(
            content=payload,
            media_type="application/json",
            headers={"Content-Encoding": "deflate", "Content-Length": str(len(payload))},
        )

    from starlette.responses import Response

    upstream_app = Starlette(
        routes=[
            Route("/gzip", compressed_gzip, methods=["GET"]),
            Route("/deflate", compressed_raw_deflate, methods=["GET"]),
        ]
    )
    token = generate_session_token()
    proxy_app = create_proxy_app(
        ProxyConfig(
            policy=_make_policy(),
            vault=_make_vault(tmp_path),
            session_token=token,
            require_token=True,
            upstream_scheme="http",
            allow_insecure_upstream_for_tests=True,
            upstream_transport=httpx.ASGITransport(app=upstream_app),
        )
    )

    transport = httpx.ASGITransport(app=proxy_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8443") as client:
        r_gz = await client.get("/stripe/gzip", headers={"X-Broker-Token": token})
        assert r_gz.status_code == 200
        assert captured[-1]["accept-encoding"] == "identity"
        assert "content-encoding" not in r_gz.headers
        assert "content-length" not in r_gz.headers
        assert _FAKE_SECRET not in r_gz.text
        assert "[REDACTED:stripe]" in r_gz.text

        r_def = await client.get("/stripe/deflate", headers={"X-Broker-Token": token})
        assert r_def.status_code == 200
        assert "content-encoding" not in r_def.headers
        assert "content-length" not in r_def.headers
        assert _FAKE_SECRET not in r_def.text
        assert "[REDACTED:stripe]" in r_def.text


async def test_proxy_rejects_dangerous_paths(tmp_path: Path) -> None:
    async def ok(_req: Request) -> JSONResponse:
        return JSONResponse({"ok": True})

    upstream_app = Starlette(routes=[Route("/v1/echo", ok, methods=["GET"])])
    token = generate_session_token()
    proxy_app = create_proxy_app(
        ProxyConfig(
            policy=_make_policy(),
            vault=_make_vault(tmp_path),
            session_token=token,
            require_token=True,
            upstream_scheme="http",
            allow_insecure_upstream_for_tests=True,
            upstream_transport=httpx.ASGITransport(app=upstream_app),
        )
    )

    transport = httpx.ASGITransport(app=proxy_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8443") as client:
        for bad_path in (
            "/stripe/%2e%2e/echo",
            "/stripe/%2E/echo",
            "/stripe/.%2e/echo",
            "/stripe/v1\\echo",
            "/stripe/v1%5cecho",
            "/stripe/v1/@evil",
            "/stripe/v1/%40evil",
        ):
            r = await client.get(bad_path, headers={"X-Broker-Token": token})
            assert r.status_code == 400, f"expected 400 for {bad_path}, got {r.status_code}"

    # Literal ".." and "//" prefix in raw_path (bypassing httpx.URL client-side normalization)
    for raw_bad in (b"/stripe/v1/../echo", b"//stripe/v1/echo"):
        captured_status: list[int] = []

        async def _receive() -> dict[str, object]:
            return {"type": "http.request", "body": b"", "more_body": False}

        async def _send(
            message: dict[str, object], status_out: list[int] = captured_status
        ) -> None:
            if message["type"] == "http.response.start":
                status_out.append(int(message["status"]))  # type: ignore[arg-type]

        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": raw_bad.decode("ascii"),
            "raw_path": raw_bad,
            "query_string": b"",
            "headers": [(b"x-broker-token", token.encode()), (b"host", b"127.0.0.1")],
        }
        await proxy_app(scope, _receive, _send)
        assert captured_status == [400], f"expected 400 for {raw_bad!r}"


async def test_proxy_validates_host_header_and_https_upstream(tmp_path: Path) -> None:
    import pytest

    with pytest.raises(ValueError, match="https"):
        create_proxy_app(
            ProxyConfig(
                policy=_make_policy(),
                vault=_make_vault(tmp_path),
                session_token="tok",
                upstream_scheme="http",
            )
        )

    async def ok(_req: Request) -> JSONResponse:
        return JSONResponse({"ok": True})

    upstream_app = Starlette(routes=[Route("/v1/echo", ok, methods=["GET"])])
    token = generate_session_token()
    proxy_app = create_proxy_app(
        ProxyConfig(
            policy=_make_policy(),
            vault=_make_vault(tmp_path),
            session_token=token,
            require_token=True,
            upstream_scheme="http",
            allow_insecure_upstream_for_tests=True,
            upstream_transport=httpx.ASGITransport(app=upstream_app),
        )
    )

    transport = httpx.ASGITransport(app=proxy_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8443") as client:
        r_bad = await client.get(
            "/stripe/v1/echo",
            headers={"X-Broker-Token": token, "Host": "evil.com"},
        )
        assert r_bad.status_code == 403

        r_lh = await client.get(
            "/stripe/v1/echo",
            headers={"X-Broker-Token": token, "Host": "localhost:8443"},
        )
        assert r_lh.status_code == 200


async def test_proxy_fails_closed_on_unsupported_content_encoding_br(tmp_path: Path) -> None:
    from starlette.responses import Response

    async def br_response(_req: Request) -> Response:
        return Response(
            content=b"\xce\xb2\xc3\xa9fake-brotli-bytes",
            media_type="application/json",
            headers={"Content-Encoding": "br"},
        )

    upstream_app = Starlette(routes=[Route("/br", br_response, methods=["GET"])])
    token = generate_session_token()
    proxy_app = create_proxy_app(
        ProxyConfig(
            policy=_make_policy(),
            vault=_make_vault(tmp_path),
            session_token=token,
            require_token=True,
            upstream_scheme="http",
            allow_insecure_upstream_for_tests=True,
            upstream_transport=httpx.ASGITransport(app=upstream_app),
        )
    )

    transport = httpx.ASGITransport(app=proxy_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8443") as client:
        r = await client.get("/stripe/br", headers={"X-Broker-Token": token})
        assert r.status_code == 502


async def test_proxy_preserves_trailing_slash_and_allows_at_in_query(tmp_path: Path) -> None:
    seen: list[tuple[str, str]] = []

    async def users(request: Request) -> JSONResponse:
        seen.append((request.url.path, request.url.query))
        return JSONResponse({"path": request.url.path, "query": request.url.query})

    upstream_app = Starlette(routes=[Route("/v1/users/", users, methods=["GET"])])
    token = generate_session_token()
    proxy_app = create_proxy_app(
        ProxyConfig(
            policy=_make_policy(),
            vault=_make_vault(tmp_path),
            session_token=token,
            require_token=True,
            upstream_scheme="http",
            allow_insecure_upstream_for_tests=True,
            upstream_transport=httpx.ASGITransport(app=upstream_app),
        )
    )

    transport = httpx.ASGITransport(app=proxy_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8443") as client:
        r = await client.get(
            "/stripe/v1/users/?email=user@example.com",
            headers={"X-Broker-Token": token},
        )
        assert r.status_code == 200
        assert seen == [("/v1/users/", "email=user@example.com")]


async def test_proxy_strips_hop_by_hop_both_ways_and_rejects_duplicate_auth(
    tmp_path: Path,
) -> None:
    captured: list[dict[str, str]] = []

    async def echo(request: Request) -> JSONResponse:
        captured.append(dict(request.headers))
        return JSONResponse(
            {"ok": True},
            headers={
                "Connection": "keep-alive, X-Custom-Hop",
                "Upgrade": "websocket",
                "TE": "trailers",
                "Trailer": "X-Checksum",
                "X-Custom-Hop": "drop-me",
            },
        )

    upstream_app = Starlette(routes=[Route("/v1/echo", echo, methods=["GET"])])
    token = generate_session_token()
    proxy_app = create_proxy_app(
        ProxyConfig(
            policy=_make_policy(),
            vault=_make_vault(tmp_path),
            session_token=token,
            require_token=True,
            upstream_scheme="http",
            allow_insecure_upstream_for_tests=True,
            upstream_transport=httpx.ASGITransport(app=upstream_app),
        )
    )

    transport = httpx.ASGITransport(app=proxy_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8443") as client:
        r = await client.get(
            "/stripe/v1/echo",
            headers=[
                ("X-Broker-Token", token),
                ("Connection", "keep-alive, X-Secret-Hop"),
                ("Upgrade", "h2c"),
                ("TE", "trailers"),
                ("Trailer", "X-Foo"),
                ("X-Secret-Hop", "should-be-dropped"),
            ],
        )
        assert r.status_code == 200
        assert "x-secret-hop" not in captured[-1].get("connection", "").lower()
        for h in ("upgrade", "te", "trailer", "x-secret-hop"):
            assert h not in captured[-1], f"request hop-by-hop header {h} leaked upstream"
        for h in ("connection", "upgrade", "te", "trailer", "x-custom-hop"):
            assert h not in r.headers, f"response hop-by-hop header {h} leaked to client"

        # Duplicate Authorization header must be rejected with 400
        r_dup = await client.get(
            "/stripe/v1/echo",
            headers=[
                ("X-Broker-Token", token),
                ("Authorization", "Bearer one"),
                ("Authorization", "Bearer two"),
            ],
        )
        assert r_dup.status_code == 400

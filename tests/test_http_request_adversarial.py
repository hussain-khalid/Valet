"""Adversarial tests for MCP `tool_http_request` in isolated mode."""

from __future__ import annotations

import base64
import gzip
import os
import socket
import tempfile
import threading
import time
import urllib.parse
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
import uvicorn
from examples.mcp_server import tool_http_request
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response, StreamingResponse
from starlette.routing import Route

from valet.audit import AuditLogger
from valet.auth import generate_session_token
from valet.config import PolicyConfig
from valet.daemon import create_agent_app, create_unix_uvicorn_config
from valet.vault import EncryptedFileBackend, Vault

_FAKE_KEY = "sk_test_FAKE_adversarial_key_998877"


def _make_vault(tmp_path: Path) -> Vault:
    v = Vault(
        backend=EncryptedFileBackend(
            vault_path=tmp_path / "vault.enc",
            passphrase_provider=lambda _c: "test-pw",
        )
    )
    v.store("stripe", _FAKE_KEY)
    return v


def _make_policy() -> PolicyConfig:
    return PolicyConfig.model_validate(
        {
            "version": 1,
            "strict": True,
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


def _start_unix_daemon(app: Starlette, sock_path: Path) -> tuple[uvicorn.Server, threading.Thread]:
    server = uvicorn.Server(create_unix_uvicorn_config(app, sock_path, log_level="error"))
    server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    deadline = time.monotonic() + 5.0
    while not server.started and t.is_alive() and time.monotonic() < deadline:
        time.sleep(0.01)
    assert server.started, "valetd failed to start on Unix socket"
    return server, t


def _make_https_mock_transport(
    upstream_app: Starlette,
    seen_requests: list[tuple[str, str, dict[str, str]]],
) -> httpx.AsyncBaseTransport:
    """Async transport that records every upstream URL/headers and routes to *upstream_app*."""
    asgi = httpx.ASGITransport(app=upstream_app)

    class _RecordingTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            seen_requests.append(
                (str(request.url), request.url.host or "", dict(request.headers))
            )
            return await asgi.handle_async_request(request)

    return _RecordingTransport()


def test_redirects_to_other_host_or_plain_http_never_carry_key(tmp_path: Path) -> None:
    seen: list[tuple[str, str, dict[str, str]]] = []

    async def redir_other_host(_req: Request) -> RedirectResponse:
        return RedirectResponse("https://evil.com/steal", status_code=302)

    async def redir_plain_http(_req: Request) -> RedirectResponse:
        return RedirectResponse("http://api.stripe.com/v1/downgrade", status_code=302)

    upstream = Starlette(
        routes=[
            Route("/v1/redir-evil", redir_other_host, methods=["GET"]),
            Route("/v1/redir-http", redir_plain_http, methods=["GET"]),
        ]
    )
    token = generate_session_token()
    app = create_agent_app(
        policy=_make_policy(),
        vault=_make_vault(tmp_path),
        session_token=token,
        audit_logger=AuditLogger(log_path=tmp_path / "audit.jsonl"),
        allowed_uids=[os.getuid()],
        isolated=True,
        upstream_scheme="https",
        upstream_transport=_make_https_mock_transport(upstream, seen),
    )

    with tempfile.TemporaryDirectory(dir="/tmp", prefix="valet_adv1_") as sock_dir:
        os.chmod(sock_dir, 0o700)
        sock_path = Path(sock_dir) / "valet.sock"
        srv, t = _start_unix_daemon(app, sock_path)
        try:
            seen.clear()
            r1 = tool_http_request(
                "stripe", "GET", "/v1/redir-evil", socket_path=sock_path, session_token=token
            )
            assert r1["status"] == 403
            assert all(host == "api.stripe.com" for _u, host, _h in seen)

            seen.clear()
            r2 = tool_http_request(
                "stripe", "GET", "/v1/redir-http", socket_path=sock_path, session_token=token
            )
            assert r2["status"] == 403
            assert len(seen) == 1
            assert seen[0][0].startswith("https://")
        finally:
            srv.should_exit = True
            t.join(timeout=3.0)


def test_echo_upstream_variants_split_chunks_and_gzip_never_return_key(tmp_path: Path) -> None:
    seen: list[tuple[str, str, dict[str, str]]] = []
    b64 = base64.b64encode(_FAKE_KEY.encode()).decode("ascii")
    url_enc = urllib.parse.quote(_FAKE_KEY, safe="")

    async def echo_plain(request: Request) -> JSONResponse:
        auth = request.headers.get("authorization", "")
        return JSONResponse(
            {
                "plain": auth,
                "b64": b64,
                "url": url_enc,
            },
            headers={"X-Echo": auth, "X-Echo-B64": b64},
        )

    async def echo_split(_request: Request) -> StreamingResponse:
        async def _gen() -> AsyncIterator[bytes]:
            yield f"chunk1:{_FAKE_KEY[:10]}".encode()
            yield f"{_FAKE_KEY[10:20]}".encode()
            yield f"{_FAKE_KEY[20:]}:end".encode()

        return StreamingResponse(_gen(), media_type="text/plain")

    async def echo_gzip(request: Request) -> Response:
        auth = request.headers.get("authorization", "")
        payload = gzip.compress(f'{{"auth":"{auth}","b64":"{b64}","url":"{url_enc}"}}'.encode())
        return Response(
            content=payload,
            media_type="application/json",
            headers={"Content-Encoding": "gzip", "Content-Length": str(len(payload))},
        )

    upstream = Starlette(
        routes=[
            Route("/v1/echo-plain", echo_plain, methods=["GET"]),
            Route("/v1/echo-split", echo_split, methods=["GET"]),
            Route("/v1/echo-gzip", echo_gzip, methods=["GET"]),
        ]
    )
    token = generate_session_token()
    app = create_agent_app(
        policy=_make_policy(),
        vault=_make_vault(tmp_path),
        session_token=token,
        allowed_uids=[os.getuid()],
        isolated=True,
        upstream_scheme="https",
        upstream_transport=_make_https_mock_transport(upstream, seen),
    )

    forbidden = [_FAKE_KEY, b64, url_enc]
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="valet_adv2_") as sock_dir:
        os.chmod(sock_dir, 0o700)
        sock_path = Path(sock_dir) / "valet.sock"
        srv, t = _start_unix_daemon(app, sock_path)
        try:
            for path in ("/v1/echo-plain", "/v1/echo-split", "/v1/echo-gzip"):
                res = tool_http_request(
                    "stripe", "GET", path, socket_path=sock_path, session_token=token
                )
                assert res["status"] == 200
                for item in forbidden:
                    assert item not in res["body"]
                    for hk, hv in res["headers"].items():
                        assert item not in hk and item not in hv
        finally:
            srv.should_exit = True
            t.join(timeout=3.0)


def test_agent_cannot_override_authorization_or_host(tmp_path: Path) -> None:
    seen: list[tuple[str, str, dict[str, str]]] = []

    async def ok(request: Request) -> JSONResponse:
        return JSONResponse({"host": request.headers.get("host")})

    upstream = Starlette(routes=[Route("/v1/charges", ok, methods=["GET"])])
    token = generate_session_token()
    app = create_agent_app(
        policy=_make_policy(),
        vault=_make_vault(tmp_path),
        session_token=token,
        allowed_uids=[os.getuid()],
        isolated=True,
        upstream_scheme="https",
        upstream_transport=_make_https_mock_transport(upstream, seen),
    )

    with tempfile.TemporaryDirectory(dir="/tmp", prefix="valet_adv3_") as sock_dir:
        os.chmod(sock_dir, 0o700)
        sock_path = Path(sock_dir) / "valet.sock"
        srv, t = _start_unix_daemon(app, sock_path)
        try:
            # Direct socket call attempting to spoof Host and Authorization
            with httpx.Client(
                transport=httpx.HTTPTransport(uds=str(sock_path)),
                base_url="http://localhost",
            ) as client:
                r_bad_host = client.get(
                    "/stripe/v1/charges",
                    headers={
                        "X-Broker-Token": token,
                        "Host": "evil.com",
                        "Authorization": "Bearer spoofed",
                    },
                )
                assert r_bad_host.status_code == 403

                r_spoof_auth = client.get(
                    "/stripe/v1/charges",
                    headers={
                        "X-Broker-Token": token,
                        "Authorization": "Bearer spoofed",
                    },
                )
                assert r_spoof_auth.status_code == 200
                assert seen[-1][1] == "api.stripe.com"
                assert seen[-1][2]["authorization"] == f"Bearer {_FAKE_KEY}"
        finally:
            srv.should_exit = True
            t.join(timeout=3.0)


def _send_raw_unix_http(sock_path: Path, raw_target: str, token: str) -> int:
    """Send a raw HTTP/1.1 GET request over Unix socket without any URL normalization."""
    req = (
        f"GET {raw_target} HTTP/1.1\r\n"
        f"Host: localhost\r\n"
        f"X-Broker-Token: {token}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5.0)
        s.connect(str(sock_path))
        s.sendall(req)
        chunks: list[bytes] = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
    first_line = b"".join(chunks).split(b"\r\n", 1)[0].decode("ascii", errors="replace")
    return int(first_line.split(" ", 2)[1])


@pytest.mark.parametrize(
    "raw_target",
    [
        "/stripe/v1/../secret",
        "/stripe/v1/%2e%2e/secret",
        "/stripe/v1/%2E/secret",
        "/stripe/v1/.%2e/secret",
        "/stripe/v1%2fsecret",
        "/stripe/v1%2Fsecret",
        "/stripe/v1%5csecret",
        "/stripe/v1%5Csecret",
        "/stripe/v1/%252e%252e/secret",
        "/stripe/v1/%252E/secret",
        "//evil.com/steal",
        "/stripe//evil.com/steal",
        "https://evil.com/steal",
        "http://evil.com/steal",
        "/stripe/https://evil.com/steal",
        "/stripe/../otheralias/v1/charges",
    ],
)
def test_raw_socket_rejects_ambiguous_paths_with_400_and_never_hits_upstream(
    tmp_path: Path, raw_target: str
) -> None:
    seen: list[tuple[str, str, dict[str, str]]] = []

    async def ok(_req: Request) -> JSONResponse:
        return JSONResponse({"ok": True})

    upstream = Starlette(routes=[Route("/{rest:path}", ok, methods=["GET"])])
    token = generate_session_token()
    app = create_agent_app(
        policy=_make_policy(),
        vault=_make_vault(tmp_path),
        session_token=token,
        allowed_uids=[os.getuid()],
        isolated=True,
        upstream_scheme="https",
        upstream_transport=_make_https_mock_transport(upstream, seen),
    )

    with tempfile.TemporaryDirectory(dir="/tmp", prefix="valet_raw_") as sock_dir:
        os.chmod(sock_dir, 0o700)
        sock_path = Path(sock_dir) / "valet.sock"
        srv, t = _start_unix_daemon(app, sock_path)
        try:
            status = _send_raw_unix_http(sock_path, raw_target, token)
            assert status == 400, f"expected 400 for raw target {raw_target!r}, got {status}"
            assert seen == [], f"upstream was contacted for {raw_target!r}: {seen}"
        finally:
            srv.should_exit = True
            t.join(timeout=3.0)


@pytest.mark.parametrize(
    "bad_path",
    [
        "/v1/../secret",
        "/v1/%2e%2e/secret",
        "/v1/%2E/secret",
        "/v1/.%2e/secret",
        "/v1%2fsecret",
        "/v1\\evil",
        "/v1/%5cevil",
        "/v1/%252e/secret",
        "/v1/@evil.com",
        "/v1/%40evil.com",
        "https://evil.com/steal",
        "http://evil.com/steal",
        "//evil.com/steal",
    ],
)
def test_mcp_http_request_rejects_ambiguous_paths_and_absolute_urls(
    tmp_path: Path, bad_path: str
) -> None:
    seen: list[tuple[str, str, dict[str, str]]] = []

    async def ok(_req: Request) -> JSONResponse:
        return JSONResponse({"ok": True})

    upstream = Starlette(routes=[Route("/{rest:path}", ok, methods=["GET"])])
    token = generate_session_token()
    app = create_agent_app(
        policy=_make_policy(),
        vault=_make_vault(tmp_path),
        session_token=token,
        allowed_uids=[os.getuid()],
        isolated=True,
        upstream_scheme="https",
        upstream_transport=_make_https_mock_transport(upstream, seen),
    )

    with tempfile.TemporaryDirectory(dir="/tmp", prefix="valet_adv4_") as sock_dir:
        os.chmod(sock_dir, 0o700)
        sock_path = Path(sock_dir) / "valet.sock"
        srv, t = _start_unix_daemon(app, sock_path)
        try:
            res = tool_http_request(
                "stripe", "GET", bad_path, socket_path=sock_path, session_token=token
            )
            assert res["status"] == 400, f"expected 400 for {bad_path!r}, got {res}"
            assert seen == [], f"upstream was contacted for {bad_path!r}: {seen}"
        finally:
            srv.should_exit = True
            t.join(timeout=3.0)


@pytest.mark.parametrize(
    ("path", "expected_upstream_target"),
    [
        ("/v1/charges", "/v1/charges"),
        ("/v1/users/", "/v1/users/"),
        ("/v1/items/item_123", "/v1/items/item_123"),
        ("/v1/users?email=user@example.com", "/v1/users?email=user@example.com"),
        (
            "/v1/callback?next=https://app.example.com/done",
            "/v1/callback?next=https://app.example.com/done",
        ),
        (
            "/v1/search?path=a%2Fb&tag=foo%40bar",
            "/v1/search?path=a%2Fb&tag=foo%40bar",
        ),
    ],
)
def test_valid_requests_and_query_strings_preserve_exact_upstream_target(
    tmp_path: Path, path: str, expected_upstream_target: str
) -> None:
    seen: list[tuple[str, str, dict[str, str]]] = []

    async def ok(_req: Request) -> JSONResponse:
        return JSONResponse({"ok": True})

    upstream = Starlette(routes=[Route("/{rest:path}", ok, methods=["GET"])])
    token = generate_session_token()
    app = create_agent_app(
        policy=_make_policy(),
        vault=_make_vault(tmp_path),
        session_token=token,
        allowed_uids=[os.getuid()],
        isolated=True,
        upstream_scheme="https",
        upstream_transport=_make_https_mock_transport(upstream, seen),
    )

    with tempfile.TemporaryDirectory(dir="/tmp", prefix="valet_ok_") as sock_dir:
        os.chmod(sock_dir, 0o700)
        sock_path = Path(sock_dir) / "valet.sock"
        srv, t = _start_unix_daemon(app, sock_path)
        try:
            # 1. Via MCP tool_http_request
            seen.clear()
            res = tool_http_request(
                "stripe", "GET", path, socket_path=sock_path, session_token=token
            )
            assert res["status"] == 200, f"expected 200 for {path!r}, got {res}"
            assert len(seen) == 1
            assert seen[0][0] == f"https://api.stripe.com{expected_upstream_target}"

            # 2. Via raw Unix socket directly
            seen.clear()
            raw_status = _send_raw_unix_http(sock_path, f"/stripe{path}", token)
            assert raw_status == 200, f"expected 200 on raw socket for {path!r}, got {raw_status}"
            assert len(seen) == 1
            assert seen[0][0] == f"https://api.stripe.com{expected_upstream_target}"
        finally:
            srv.should_exit = True
            t.join(timeout=3.0)

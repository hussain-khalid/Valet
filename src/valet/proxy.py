"""HTTP egress proxy that injects credentials for allowlisted hosts and scrubs responses."""

from __future__ import annotations

import codecs
import posixpath
from collections.abc import AsyncIterator, Callable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, urljoin, urlparse

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from valet.audit import AuditLogger
from valet.auth import (
    PeerCredentials,
    resolve_peer_credentials_from_scope,
    verify_session_token,
)
from valet.config import AliasPolicy, PolicyConfig
from valet.execwrap import ExecConfig, ExecError, run_exec
from valet.minter import MinterError, build_minter
from valet.scrubber import Scrubber, StreamScrubber
from valet.vault import Vault, VaultError

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "content-length",
        "content-encoding",
    }
)
_DECODABLE_ENCODINGS = frozenset({"", "identity", "gzip", "x-gzip", "deflate"})


@dataclass(slots=True)
class ProxyConfig:
    """Configuration for the HTTP egress proxy."""

    policy: PolicyConfig
    vault: Vault
    session_token: str | None = None
    require_token: bool = True
    session_id: str = "session"
    audit_logger: AuditLogger | None = None
    max_request_bytes: int = 10 * 1024 * 1024
    request_timeout_seconds: float = 30.0
    max_redirects: int = 5
    strict: bool = True
    isolated: bool = False
    # Peer credential allowlist for Unix domain sockets
    allowed_uids: list[int] | None = None
    allowed_gids: list[int] | None = None
    peer_cred_resolver: Callable[[Mapping[str, Any]], PeerCredentials | None] | None = None
    allowed_host_headers: frozenset[str] = frozenset({"localhost", "127.0.0.1"})
    # Test / local upstream overrides (production always uses https on default port)
    upstream_scheme: str = "https"
    upstream_port: int | None = None
    upstream_transport: httpx.AsyncBaseTransport | None = None
    allow_insecure_upstream_for_tests: bool = False


def _validate_and_normalize_path(raw_path: str, decoded_path: str) -> str | None:
    """Validate and normalize request path, returning None if ambiguous or dangerous."""
    if not raw_path.startswith("/") or not decoded_path.startswith("/"):
        return None
    raw_lower = raw_path.lower()
    if "//" in raw_path or "//" in decoded_path:
        return None
    if "://" in raw_path or "://" in decoded_path:
        return None
    if "\\" in raw_path or "\\" in decoded_path or "%5c" in raw_lower:
        return None
    if "%2f" in raw_lower or "%25" in raw_lower:
        return None
    if "@" in raw_path or "@" in decoded_path or "%40" in raw_lower:
        return None

    for seg in raw_path.split("/"):
        if seg in {".", ".."} or "%2e" in seg.lower():
            return None

    unquoted = unquote(decoded_path)
    double_unquoted = unquote(unquoted)
    for candidate in (unquoted, double_unquoted):
        if "\\" in candidate or "@" in candidate or "//" in candidate or "://" in candidate:
            return None
        for seg in candidate.split("/"):
            if seg in {".", ".."}:
                return None

    norm = posixpath.normpath(decoded_path)
    if not norm.startswith("/"):
        norm = "/" + norm
    if decoded_path.endswith("/") and not norm.endswith("/"):
        norm += "/"
    return norm


def _parse_alias_and_path(raw_path: str) -> tuple[str, str] | None:
    stripped = raw_path.lstrip("/")
    if not stripped:
        return None
    if "/" in stripped:
        alias, rest = stripped.split("/", 1)
        return alias, "/" + rest
    return stripped, "/"


def _build_upstream_url(
    scheme: str,
    host: str,
    port: int | None,
    path: str,
    query: str,
) -> str:
    netloc = f"{host}:{port}" if port is not None else host
    base = f"{scheme}://{netloc}{path}"
    if query:
        return f"{base}?{query}"
    return base


def _connection_header_tokens(incoming: object) -> set[str]:
    """Extract header names listed in Connection headers (RFC 7230 Section 6.1)."""
    tokens: set[str] = set()
    for k, v in incoming.items():  # type: ignore[union-attr]
        if k.lower() == "connection":
            for part in str(v).split(","):
                name = part.strip().lower()
                if name:
                    tokens.add(name)
    return tokens


def _sanitize_request_headers(
    incoming: httpx.Headers | dict[str, str] | object,
    inject_header_name: str | None,
) -> dict[str, str]:
    """Strip Authorization, Host, Proxy-*, hop-by-hop, broker headers, and injection header."""
    stripped: dict[str, str] = {}
    inject_lower = inject_header_name.lower() if inject_header_name else None
    hop_by_hop = _HOP_BY_HOP_HEADERS | _connection_header_tokens(incoming)

    for k, v in incoming.items():  # type: ignore[union-attr]
        kl = k.lower()
        if kl in {
            "accept-encoding",
            "authorization",
            "host",
            "x-broker-token",
            "x-broker-host",
        }:
            continue
        if kl in hop_by_hop or kl.startswith("proxy-"):
            continue
        if inject_lower and kl == inject_lower:
            continue
        stripped[k] = v

    # Request uncompressed responses so streaming scrubbing works on text payloads
    stripped["Accept-Encoding"] = "identity"
    return stripped


def _inject_credential(
    alias_policy: AliasPolicy,
    secret: str,
    headers: dict[str, str],
    url: str,
) -> str:
    """Inject credential into headers or query string per policy."""
    assert alias_policy.inject is not None
    formatted = alias_policy.inject.format.replace("{secret}", secret)
    if alias_policy.inject.type == "header":
        headers[alias_policy.inject.name] = formatted
        return url

    # Query parameter injection
    parsed = httpx.URL(url)
    params = list(parsed.params.multi_items())
    params.append((alias_policy.inject.name, formatted))
    return str(parsed.copy_with(params=params))


def _is_valid_local_host_header(
    host_header: str | None,
    allowed_hosts: frozenset[str] = frozenset({"localhost", "127.0.0.1"}),
) -> bool:
    """Validate that the incoming Host header is in *allowed_hosts* (with optional port)."""
    if not host_header:
        return False
    host = host_header.strip().lower()
    if ":" in host:
        hostname, port_str = host.rsplit(":", 1)
        if not port_str.isdigit():
            return False
    else:
        hostname = host
    return hostname in allowed_hosts


def create_proxy_app(config: ProxyConfig) -> Starlette:
    """Create the ASGI Starlette application for the HTTP egress proxy."""
    if config.upstream_scheme != "https" and not config.allow_insecure_upstream_for_tests:
        raise ValueError(
            "upstream_scheme must be 'https' unless allow_insecure_upstream_for_tests=True"
        )
    if not config.allowed_host_headers:
        raise ValueError("allowed_host_headers must not be empty")
    for h in config.allowed_host_headers:
        if not h or "*" in h or "?" in h or any(ch.isspace() for ch in h):
            raise ValueError(f"invalid allowed_host_headers entry {h!r}: wildcards are forbidden")

    def _audit(
        *,
        alias: str,
        target: str,
        status: int | None,
        decision: str,
        reason: str | None = None,
    ) -> None:
        if config.audit_logger is not None:
            config.audit_logger.log(
                alias=alias,
                mode="http",
                target=target,
                status=status,
                caller=config.session_id,
                decision=decision,  # type: ignore[arg-type]
                reason=reason,
            )

    def _audit_exec(
        *,
        alias: str,
        target: str,
        status: int | None,
        decision: str,
        reason: str | None = None,
    ) -> None:
        if config.audit_logger is not None:
            config.audit_logger.log(
                alias=alias,
                mode="exec",
                target=target,
                status=status,
                caller=config.session_id,
                decision=decision,  # type: ignore[arg-type]
                reason=reason,
            )

    def _authenticate_caller(request: Request, *, mode: str = "http") -> Response | None:
        audit_fn = _audit if mode == "http" else _audit_exec
        # -1. Peer credential check (when configured for Unix domain socket)
        if config.allowed_uids is not None or config.allowed_gids is not None:
            resolver = config.peer_cred_resolver or resolve_peer_credentials_from_scope
            creds = resolver(request.scope)
            if creds is None:
                audit_fn(
                    alias="-",
                    target=request.url.path,
                    status=403,
                    decision="denied",
                    reason="peer_credentials_unavailable",
                )
                return JSONResponse({"error": "unauthorized peer"}, status_code=403)
            if config.allowed_uids is not None and creds.uid not in config.allowed_uids:
                audit_fn(
                    alias="-",
                    target=request.url.path,
                    status=403,
                    decision="denied",
                    reason="peer_uid_not_allowed",
                )
                return JSONResponse({"error": "unauthorized peer"}, status_code=403)
            if config.allowed_gids is not None and not (
                creds.group_ids() & set(config.allowed_gids)
            ):
                audit_fn(
                    alias="-",
                    target=request.url.path,
                    status=403,
                    decision="denied",
                    reason="peer_gid_not_allowed",
                )
                return JSONResponse({"error": "unauthorized peer"}, status_code=403)

        # 0. Validate Host header is localhost / 127.0.0.1 (or configured container alias)
        if not _is_valid_local_host_header(
            request.headers.get("host"), config.allowed_host_headers
        ):
            audit_fn(
                alias="-",
                target=request.url.path,
                status=403,
                decision="denied",
                reason="invalid_host_header",
            )
            return JSONResponse({"error": "invalid Host header"}, status_code=403)

        # 1. Authenticate caller
        if config.require_token:
            provided = request.headers.get("x-broker-token")
            if not config.session_token or not verify_session_token(
                provided, config.session_token
            ):
                audit_fn(
                    alias="-",
                    target=request.url.path,
                    status=401,
                    decision="denied",
                    reason="unauthorized",
                )
                return JSONResponse({"error": "unauthorized"}, status_code=401)
        return None

    async def handle_exec(request: Request) -> Response:
        auth_err = _authenticate_caller(request, mode="exec")
        if auth_err is not None:
            return auth_err

        alias = request.path_params.get("alias", "")
        try:
            payload = await request.json()
        except Exception:
            _audit_exec(
                alias=alias or "-",
                target=request.url.path,
                status=400,
                decision="denied",
                reason="invalid_json",
            )
            return JSONResponse({"error": "invalid JSON body"}, status_code=400)

        if not isinstance(payload, dict) or not isinstance(payload.get("argv"), list):
            _audit_exec(
                alias=alias or "-",
                target=request.url.path,
                status=400,
                decision="denied",
                reason="invalid_argv",
            )
            return JSONResponse(
                {"error": "body must be JSON object with 'argv' list"}, status_code=400
            )

        argv = payload["argv"]
        if not all(isinstance(arg, str) for arg in argv):
            _audit_exec(
                alias=alias or "-",
                target=request.url.path,
                status=400,
                decision="denied",
                reason="invalid_argv",
            )
            return JSONResponse({"error": "'argv' entries must be strings"}, status_code=400)

        try:
            res = run_exec(
                alias=alias,
                argv=argv,
                config=ExecConfig(
                    policy=config.policy,
                    vault=config.vault,
                    audit_logger=config.audit_logger,
                    session_id=config.session_id,
                    strict=config.strict or config.policy.strict,
                    isolated=config.isolated,
                ),
            )
        except ExecError as exc:
            return JSONResponse({"error": str(exc)}, status_code=403)

        return JSONResponse(
            {
                "exit_code": res.exit_code,
                "stdout": res.stdout,
                "stderr": res.stderr,
                "truncated": res.truncated,
            }
        )

    async def handle_proxy(request: Request) -> Response:
        auth_err = _authenticate_caller(request, mode="http")
        if auth_err is not None:
            return auth_err

        # 1b. Reject duplicate Authorization headers
        if len(request.headers.getlist("authorization")) > 1:
            _audit(
                alias="-",
                target=request.url.path,
                status=400,
                decision="denied",
                reason="duplicate_authorization_header",
            )
            return JSONResponse({"error": "duplicate Authorization header"}, status_code=400)

        # 2. Validate & normalize path, then parse /<alias>/<path>
        raw_path_bytes = request.scope.get("raw_path")
        raw_path_str = (
            raw_path_bytes.decode("latin-1")
            if isinstance(raw_path_bytes, bytes | bytearray) and raw_path_bytes
            else request.url.path
        )
        normalized_path = _validate_and_normalize_path(raw_path_str, request.url.path)
        if normalized_path is None:
            _audit(
                alias="-",
                target=request.url.path,
                status=400,
                decision="denied",
                reason="invalid_path",
            )
            return JSONResponse({"error": "invalid request path"}, status_code=400)

        parsed_route = _parse_alias_and_path(normalized_path)
        if parsed_route is None:
            _audit(
                alias="-",
                target=request.url.path,
                status=404,
                decision="denied",
                reason="missing_alias",
            )
            return JSONResponse({"error": "missing alias in path"}, status_code=404)

        alias, upstream_path = parsed_route
        alias_policy = config.policy.aliases.get(alias)
        if alias_policy is None:
            _audit(
                alias=alias,
                target=upstream_path,
                status=404,
                decision="denied",
                reason="unknown_alias",
            )
            return JSONResponse({"error": f"unknown alias {alias!r}"}, status_code=404)

        if alias_policy.inject is None or not alias_policy.allowed_hosts:
            _audit(
                alias=alias,
                target=upstream_path,
                status=403,
                decision="denied",
                reason="http_inject_not_configured",
            )
            return JSONResponse(
                {"error": "HTTP injection not configured for alias"}, status_code=403
            )

        # 3. Resolve target host strictly from policy (never from Host header)
        requested_host = request.headers.get("x-broker-host")
        if requested_host is not None:
            target_host = requested_host.strip().lower()
            if target_host not in alias_policy.allowed_hosts:
                _audit(
                    alias=alias,
                    target=f"{target_host}{upstream_path}",
                    status=403,
                    decision="denied",
                    reason="host_not_allowlisted",
                )
                return JSONResponse({"error": "target host not allowlisted"}, status_code=403)
        else:
            target_host = alias_policy.allowed_hosts[0]

        target_display = f"{target_host}{upstream_path}"

        # 4. Enforce request body size limit
        body_chunks: list[bytes] = []
        total_bytes = 0
        async for chunk in request.stream():
            total_bytes += len(chunk)
            if total_bytes > config.max_request_bytes:
                _audit(
                    alias=alias,
                    target=target_display,
                    status=413,
                    decision="denied",
                    reason="request_too_large",
                )
                return JSONResponse({"error": "request body too large"}, status_code=413)
            body_chunks.append(chunk)
        body = b"".join(body_chunks)

        # 5. Retrieve secret from vault (after all policy checks pass)
        try:
            secret = config.vault.retrieve(alias)
        except VaultError:
            _audit(
                alias=alias,
                target=target_display,
                status=503,
                decision="denied",
                reason="vault_unavailable",
            )
            return JSONResponse({"error": "vault unavailable"}, status_code=503)

        if secret is None:
            _audit(
                alias=alias,
                target=target_display,
                status=403,
                decision="denied",
                reason="secret_not_in_vault",
            )
            return JSONResponse({"error": "secret not found for alias"}, status_code=403)

        try:
            known_secrets = config.vault.retrieve_all()
        except VaultError:
            known_secrets = {}
        if alias not in known_secrets:
            known_secrets[alias] = secret

        effective_secret = secret
        if alias_policy.minter is not None:
            try:
                effective_secret = await build_minter(alias_policy.minter).mint(secret)
                known_secrets[f"{alias}_minted"] = effective_secret
            except MinterError:
                _audit(
                    alias=alias,
                    target=target_display,
                    status=502,
                    decision="denied",
                    reason="token_mint_failed",
                )
                return JSONResponse({"error": "failed to mint short-lived token"}, status_code=502)

        inject_header_name = (
            alias_policy.inject.name if alias_policy.inject.type == "header" else None
        )
        headers = _sanitize_request_headers(request.headers, inject_header_name)
        upstream_url = _build_upstream_url(
            config.upstream_scheme,
            target_host,
            config.upstream_port,
            upstream_path,
            request.url.query,
        )
        upstream_url = _inject_credential(alias_policy, effective_secret, headers, upstream_url)

        # 6. Forward request with manual redirect enforcement & streaming scrub
        timeout = httpx.Timeout(config.request_timeout_seconds)
        client = httpx.AsyncClient(
            follow_redirects=False,
            timeout=timeout,
            transport=config.upstream_transport,
        )
        stream_ctx = None

        try:
            current_url = upstream_url
            current_method = request.method
            current_body = body

            for _ in range(config.max_redirects + 1):
                stream_ctx = client.stream(
                    method=current_method,
                    url=current_url,
                    headers=headers,
                    content=current_body,
                )
                upstream_resp = await stream_ctx.__aenter__()

                if upstream_resp.status_code in _REDIRECT_STATUSES:
                    location = upstream_resp.headers.get("location")
                    await stream_ctx.__aexit__(None, None, None)
                    stream_ctx = None

                    if not location:
                        _audit(
                            alias=alias,
                            target=target_display,
                            status=502,
                            decision="denied",
                            reason="redirect_missing_location",
                        )
                        await client.aclose()
                        return JSONResponse({"error": "redirect missing location"}, status_code=502)

                    next_url = urljoin(current_url, location)
                    parsed_next = urlparse(next_url)
                    next_host = (parsed_next.hostname or "").lower()

                    if (
                        parsed_next.scheme != config.upstream_scheme
                        or next_host not in alias_policy.allowed_hosts
                    ):
                        _audit(
                            alias=alias,
                            target=f"{next_host}{parsed_next.path}",
                            status=403,
                            decision="denied",
                            reason="redirect_host_not_allowed",
                        )
                        await client.aclose()
                        return JSONResponse(
                            {"error": "redirect to non-allowlisted host blocked"},
                            status_code=403,
                        )

                    # Strip injected header & Authorization on any redirect
                    headers.pop("Authorization", None)
                    headers.pop("authorization", None)
                    if inject_header_name:
                        for hk in list(headers.keys()):
                            if hk.lower() == inject_header_name.lower():
                                headers.pop(hk, None)

                    if upstream_resp.status_code in {301, 302, 303}:
                        current_method = "GET"
                        current_body = b""
                    current_url = next_url
                    continue

                # Fail closed on unsupported upstream Content-Encoding (e.g., br, zstd)
                content_encoding = (
                    upstream_resp.headers.get("content-encoding", "").strip().lower()
                )
                if content_encoding not in _DECODABLE_ENCODINGS:
                    await stream_ctx.__aexit__(None, None, None)
                    stream_ctx = None
                    await client.aclose()
                    _audit(
                        alias=alias,
                        target=target_display,
                        status=502,
                        decision="denied",
                        reason="unsupported_content_encoding",
                    )
                    return JSONResponse(
                        {"error": "unsupported upstream content-encoding"},
                        status_code=502,
                    )

                # Non-redirect response: scrub headers and stream scrubbed body
                scrubber = Scrubber(known_secrets)
                resp_hop_by_hop = _HOP_BY_HOP_HEADERS | _connection_header_tokens(
                    upstream_resp.headers
                )
                resp_headers: dict[str, str] = {}
                for hk, hv in upstream_resp.headers.items():
                    if hk.lower() in resp_hop_by_hop:
                        continue
                    resp_headers[hk] = scrubber.scrub(hv)

                _audit(
                    alias=alias,
                    target=target_display,
                    status=upstream_resp.status_code,
                    decision="allowed",
                )

                async def _scrubbed_stream(
                    resp: httpx.Response = upstream_resp,
                    ctx: object = stream_ctx,
                    http_client: httpx.AsyncClient = client,
                ) -> AsyncIterator[bytes]:
                    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
                    stream_scrubber = StreamScrubber(known_secrets, min_tail_len=32)
                    try:
                        async for raw_chunk in resp.aiter_bytes():
                            text = decoder.decode(raw_chunk, final=False)
                            if text:
                                scrubbed_part = stream_scrubber.feed(text)
                                if scrubbed_part:
                                    yield scrubbed_part.encode("utf-8")
                        tail_text = decoder.decode(b"", final=True)
                        if tail_text:
                            scrubbed_part = stream_scrubber.feed(tail_text)
                            if scrubbed_part:
                                yield scrubbed_part.encode("utf-8")
                        flushed = stream_scrubber.flush()
                        if flushed:
                            yield flushed.encode("utf-8")
                    finally:
                        await ctx.__aexit__(None, None, None)  # type: ignore[union-attr]
                        await http_client.aclose()

                return StreamingResponse(
                    _scrubbed_stream(),
                    status_code=upstream_resp.status_code,
                    headers=resp_headers,
                )

            _audit(
                alias=alias,
                target=target_display,
                status=502,
                decision="denied",
                reason="too_many_redirects",
            )
            await client.aclose()
            return JSONResponse({"error": "too many redirects"}, status_code=502)

        except httpx.TimeoutException:
            if stream_ctx is not None:
                await stream_ctx.__aexit__(None, None, None)
            await client.aclose()
            _audit(
                alias=alias,
                target=target_display,
                status=504,
                decision="denied",
                reason="upstream_timeout",
            )
            return JSONResponse({"error": "upstream request timed out"}, status_code=504)
        except httpx.RequestError:
            if stream_ctx is not None:
                await stream_ctx.__aexit__(None, None, None)
            await client.aclose()
            _audit(
                alias=alias,
                target=target_display,
                status=502,
                decision="denied",
                reason="upstream_error",
            )
            return JSONResponse({"error": "upstream connection failed"}, status_code=502)

    all_methods = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]

    class _ProxyStarlette(Starlette):
        async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
            if scope.get("type") == "http":
                raw_path_bytes = scope.get("raw_path")
                raw_str = (
                    raw_path_bytes.decode("latin-1")
                    if isinstance(raw_path_bytes, bytes | bytearray) and raw_path_bytes
                    else str(scope.get("path", ""))
                )
                if not raw_str.startswith("/"):
                    _audit(
                        alias="-",
                        target=raw_str,
                        status=400,
                        decision="denied",
                        reason="invalid_request_target",
                    )
                    resp = JSONResponse({"error": "invalid request path"}, status_code=400)
                    await resp(scope, receive, send)
                    return
            await super().__call__(scope, receive, send)

    return _ProxyStarlette(
        routes=[
            Route("/_valet/exec/{alias}", handle_exec, methods=["POST"]),
            Route("/{path:path}", handle_proxy, methods=all_methods),
            Route("/", handle_proxy, methods=all_methods),
        ]
    )

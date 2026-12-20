"""Thin HTTP client for talking to valetd over a Unix domain socket or TCP."""

from __future__ import annotations

from pathlib import Path

import httpx


class ValetClientError(Exception):
    """Raised when the valetd daemon cannot be reached or returns a transport error."""


class ValetClient:
    """Thin client that forwards requests to `valetd` without touching the vault."""

    def __init__(
        self,
        *,
        session_token: str,
        socket_path: str | Path | None = None,
        base_url: str = "http://127.0.0.1:8443",
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 30.0,
    ) -> None:
        self._session_token = session_token
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout
        if transport is not None:
            self._transport: httpx.AsyncBaseTransport | None = transport
        elif socket_path is not None:
            self._transport = httpx.AsyncHTTPTransport(uds=str(socket_path))
        else:
            self._transport = None

    async def request(
        self,
        method: str,
        alias: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        content: bytes | str | None = None,
    ) -> httpx.Response:
        """Send an HTTP request through `valetd`."""
        clean_path = "/" + path.lstrip("/")
        url = f"{self._base_url}/{alias}{clean_path}"
        req_headers = dict(headers or {})
        req_headers["X-Broker-Token"] = self._session_token

        try:
            async with httpx.AsyncClient(
                transport=self._transport, timeout=self._timeout
            ) as client:
                return await client.request(
                    method=method.upper(),
                    url=url,
                    headers=req_headers,
                    content=content,
                )
        except (httpx.RequestError, OSError) as exc:
            raise ValetClientError(f"valetd daemon unreachable: {exc}") from exc

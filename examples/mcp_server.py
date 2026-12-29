"""Stdio MCP server wrapping valetd over its Unix socket or HTTP proxy (fail-closed)."""

from __future__ import annotations

import json
import os
import posixpath
import sys
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import httpx


def _default_token_file() -> Path:
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg) if xdg else Path.home() / ".local" / "share"
    return base / "valet" / "session.token"


def _read_session_token() -> str:
    token_file = Path(
        os.environ.get("VALET_TOKEN_FILE", str(_default_token_file()))
    ).expanduser()
    try:
        token = token_file.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise RuntimeError(f"failed to read valetd session token {token_file}: {exc}") from exc
    if not token:
        raise RuntimeError(f"empty valetd session token in {token_file}")
    return token


def _build_client(
    *,
    socket_path: str | Path | None = None,
    transport: httpx.BaseTransport | None = None,
) -> httpx.Client:
    if transport is not None:
        return httpx.Client(transport=transport, timeout=30.0)
    resolved_sock = socket_path or os.environ.get("VALET_SOCKET_PATH")
    if resolved_sock:
        return httpx.Client(transport=httpx.HTTPTransport(uds=str(resolved_sock)), timeout=30.0)
    return httpx.Client(timeout=30.0)


def _resolve_base_url(proxy_url: str | None = None, socket_path: str | Path | None = None) -> str:
    if proxy_url:
        return proxy_url.rstrip("/")
    env_url = os.environ.get("VALET_PROXY_URL")
    if env_url:
        return env_url.rstrip("/")
    if socket_path or os.environ.get("VALET_SOCKET_PATH"):
        return "http://localhost"
    return "http://127.0.0.1:8443"


def _validate_mcp_path(path: str) -> str | None:
    """Validate *path* before sending to valetd (for a clear error; valetd enforces too)."""
    if not path or any(ch.isspace() for ch in path):
        return None
    path_only = path.split("?", 1)[0]
    if "://" in path_only or path_only.startswith("//") or "//" in path_only:
        return None
    lower = path_only.lower()
    if "\\" in path_only or "%5c" in lower or "%2f" in lower or "%25" in lower:
        return None
    if "@" in path_only or "%40" in lower:
        return None
    for seg in path_only.split("/"):
        if seg in {".", ".."} or "%2e" in seg.lower():
            return None
    unquoted = unquote(path_only)
    if "\\" in unquoted or "@" in unquoted or "//" in unquoted:
        return None
    for seg in unquoted.split("/"):
        if seg in {".", ".."}:
            return None
    normalized = "/" + path.lstrip("/")
    if "?" in normalized:
        p_part, q_part = normalized.split("?", 1)
        norm_p = posixpath.normpath(p_part)
        if p_part.endswith("/") and not norm_p.endswith("/"):
            norm_p += "/"
        return f"{norm_p}?{q_part}"
    norm_p = posixpath.normpath(normalized)
    if normalized.endswith("/") and not norm_p.endswith("/"):
        norm_p += "/"
    return norm_p


def tool_http_request(
    alias: str,
    method: str,
    path: str,
    body: str | None = None,
    *,
    proxy_url: str | None = None,
    socket_path: str | Path | None = None,
    session_token: str | None = None,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    """Forward an HTTP request through `valetd` (fail-closed if daemon is unreachable)."""
    clean_path = _validate_mcp_path(path)
    if clean_path is None:
        return {"error": f"invalid or ambiguous path: {path!r}", "status": 400}

    try:
        token = session_token if session_token is not None else _read_session_token()
    except RuntimeError as exc:
        return {"error": str(exc), "status": 503}

    base_url = _resolve_base_url(proxy_url, socket_path)
    url = f"{base_url}/{alias}{clean_path}"

    try:
        with _build_client(socket_path=socket_path, transport=transport) as client:
            resp = client.request(
                method=method.upper(),
                url=url,
                headers={"X-Broker-Token": token},
                content=body.encode("utf-8") if body is not None else None,
            )
    except (httpx.RequestError, OSError) as exc:
        return {"error": f"valetd daemon unreachable: {exc}", "status": 503}

    return {
        "status": resp.status_code,
        "headers": dict(resp.headers),
        "body": resp.text,
    }


def tool_run(
    alias: str,
    argv: list[str],
    *,
    proxy_url: str | None = None,
    socket_path: str | Path | None = None,
    session_token: str | None = None,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    """Forward an allowlisted CLI command to `valetd` over its socket (fail-closed)."""
    try:
        token = session_token if session_token is not None else _read_session_token()
    except RuntimeError as exc:
        return {"error": str(exc), "exit_code": 1, "stdout": "", "stderr": ""}

    base_url = _resolve_base_url(proxy_url, socket_path)
    url = f"{base_url}/_valet/exec/{alias}"

    try:
        with _build_client(socket_path=socket_path, transport=transport) as client:
            resp = client.post(
                url,
                headers={"X-Broker-Token": token},
                json={"argv": argv},
            )
    except (httpx.RequestError, OSError) as exc:
        return {
            "error": f"valetd daemon unreachable: {exc}",
            "exit_code": 1,
            "stdout": "",
            "stderr": "",
        }

    try:
        data = resp.json()
    except ValueError:
        return {
            "error": f"invalid response from valetd (status {resp.status_code})",
            "exit_code": 1,
            "stdout": "",
            "stderr": "",
        }

    if resp.status_code != 200:
        return {
            "error": data.get("error", f"valetd rejected exec (status {resp.status_code})"),
            "exit_code": 1,
            "stdout": "",
            "stderr": "",
        }

    return {
        "exit_code": data["exit_code"],
        "stdout": data["stdout"],
        "stderr": data["stderr"],
        "truncated": data.get("truncated", False),
    }


_TOOLS = [
    {
        "name": "http_request",
        "description": "Send an HTTP request through the local valetd proxy.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "alias": {"type": "string"},
                "method": {"type": "string"},
                "path": {"type": "string"},
                "body": {"type": "string"},
            },
            "required": ["alias", "method", "path"],
        },
    },
    {
        "name": "run",
        "description": "Run an allowlisted CLI command via valetd (refused in strict mode).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "alias": {"type": "string"},
                "argv": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["alias", "argv"],
        },
    },
]


def handle_jsonrpc_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Handle a single MCP JSON-RPC 2.0 request and return a response dict (or None)."""
    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "valet-mcp", "version": "0.1.0"},
            },
        }
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": _TOOLS}}
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "http_request":
            out = tool_http_request(
                alias=args["alias"],
                method=args["method"],
                path=args["path"],
                body=args.get("body"),
            )
        elif name == "run":
            out = tool_run(alias=args["alias"], argv=args["argv"])
        else:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Unknown tool: {name}"},
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"content": [{"type": "text", "text": json.dumps(out)}]},
        }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        msg = json.loads(line)
        resp = handle_jsonrpc_message(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()

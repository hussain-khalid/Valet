"""Minimal stdio MCP server wrapping valet HTTP proxy and `valet exec`."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import httpx

from valet.audit import AuditLogger
from valet.config import load_policy
from valet.execwrap import ExecConfig, ExecError, run_exec
from valet.vault import Vault, default_data_dir


def _read_session_token() -> str:
    token_file = Path(
        os.environ.get("VALET_TOKEN_FILE", str(default_data_dir() / "session.token"))
    ).expanduser()
    return token_file.read_text(encoding="utf-8").strip()


def tool_http_request(
    alias: str,
    method: str,
    path: str,
    body: str | None = None,
    *,
    proxy_url: str | None = None,
    session_token: str | None = None,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    """Forward an HTTP request through the local valet proxy."""
    base_url = (proxy_url or os.environ.get("VALET_PROXY_URL", "http://127.0.0.1:8443")).rstrip(
        "/"
    )
    token = session_token if session_token is not None else _read_session_token()
    clean_path = "/" + path.lstrip("/")
    url = f"{base_url}/{alias}{clean_path}"

    with httpx.Client(transport=transport, timeout=30.0) as client:
        resp = client.request(
            method=method.upper(),
            url=url,
            headers={"X-Broker-Token": token},
            content=body.encode("utf-8") if body is not None else None,
        )
    return {
        "status": resp.status_code,
        "headers": dict(resp.headers),
        "body": resp.text,
    }


def tool_run(
    alias: str,
    argv: list[str],
    *,
    policy_path: Path | None = None,
    vault: Vault | None = None,
    audit_logger: AuditLogger | None = None,
    trusted_path: str | None = None,
) -> dict[str, Any]:
    """Execute an allowlisted CLI command through `valet.execwrap`."""
    resolved_policy = load_policy(
        policy_path or Path(os.environ.get("VALET_POLICY", "policy.yaml"))
    )
    cfg = ExecConfig(
        policy=resolved_policy,
        vault=vault or Vault(),
        audit_logger=audit_logger or AuditLogger(),
    )
    if trusted_path is not None:
        cfg.trusted_path = trusted_path

    try:
        res = run_exec(alias=alias, argv=argv, config=cfg)
    except ExecError as exc:
        return {"error": str(exc), "exit_code": 1, "stdout": "", "stderr": ""}

    return {
        "exit_code": res.exit_code,
        "stdout": res.stdout,
        "stderr": res.stderr,
        "truncated": res.truncated,
    }


_TOOLS = [
    {
        "name": "http_request",
        "description": "Send an HTTP request through the local valet proxy.",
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
        "description": "Run an allowlisted CLI command via valet exec.",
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

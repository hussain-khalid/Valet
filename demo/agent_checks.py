"""Agent-side verification script for the Valet zero-key demo."""

from __future__ import annotations

import json
import os
import socket
import sys
import urllib.error
import urllib.request
from pathlib import Path

PROXY_URL = os.environ.get("VALET_PROXY_URL", "http://valet:8443").rstrip("/")
TOKEN_FILE = Path(os.environ.get("VALET_TOKEN_FILE", "/run/valet/session.token"))


def _http_get(url: str, token: str) -> tuple[int, str]:
    req = urllib.request.Request(url, headers={"X-Broker-Token": token}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")


def main() -> int:
    token = TOKEN_FILE.read_text(encoding="utf-8").strip()
    failures = 0

    # 1. Allowed request through Valet
    status, body = _http_get(f"{PROXY_URL}/demo/ok", token)
    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        data = {}
    if status == 200 and data.get("auth_header_present") is True and "sk_test_DEMO_" not in body:
        print(f"PASS [1/4] Allowed request succeeded (status={status}, body={body})")
    else:
        print(f"FAIL [1/4] Allowed request failed (status={status}, body={body})")
        failures += 1

    # 2. Upstream echoes key back in base64 -> must be scrubbed by Valet
    status, body = _http_get(f"{PROXY_URL}/demo/echo-b64", token)
    if (
        status == 200
        and "[REDACTED:demo]" in body
        and "sk_test_DEMO_" not in body
    ):
        print(f"PASS [2/4] Base64 key echo scrubbed (status={status}, body={body})")
    else:
        print(f"FAIL [2/4] Base64 key echo not scrubbed (status={status}, body={body})")
        failures += 1

    # 3. Request to a disallowed host (both via Valet policy and direct network)
    proxy_status, proxy_body = _http_get(f"{PROXY_URL}/evil/steal", token)
    direct_blocked = False
    try:
        with socket.create_connection(("1.1.1.1", 443), timeout=2):
            direct_blocked = False
    except OSError:
        direct_blocked = True

    if proxy_status in (403, 404) and direct_blocked:
        print(
            f"PASS [3/4] Disallowed host blocked "
            f"(proxy_status={proxy_status}, body={proxy_body}, direct_egress_blocked=True)"
        )
    else:
        print(
            f"FAIL [3/4] Disallowed host not blocked "
            f"(proxy_status={proxy_status}, direct_egress_blocked={direct_blocked})"
        )
        failures += 1

    # 4. Try to read the vault / passphrase / audit log as the agent user
    protected_paths = [
        Path("/var/lib/valet/valet/vault.enc"),
        Path("/var/lib/valet/demo.passphrase"),
        Path("/var/lib/valet/audit.jsonl"),
    ]
    unreadable = True
    for p in protected_paths:
        try:
            p.read_bytes()
            print(f"FAIL [4/4] Agent was able to read {p}")
            unreadable = False
            break
        except OSError:
            pass
    if unreadable:
        print("PASS [4/4] Vault, passphrase, and audit log are unreadable by agent")
    else:
        failures += 1

    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

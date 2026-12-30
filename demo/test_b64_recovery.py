"""Live demo test: check whether base64 variants allow recovering the key."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
import urllib.request
from pathlib import Path

PROXY_URL = os.environ.get("VALET_PROXY_URL", "http://valet:8443").rstrip("/")
TOKEN_FILE = Path(os.environ.get("VALET_TOKEN_FILE", "/run/valet/session.token"))


def _try_recover(encoded_val: str, target_sha256: str) -> tuple[bool, str]:
    """Attempt to base64-decode *encoded_val* and check if the secret can be recovered."""
    if "[REDACTED:" in encoded_val and len(encoded_val) <= 20:
        return False, f"redacted ({encoded_val})"

    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw = decoder(encoded_val.encode("ascii"))
        except Exception:
            continue
        text = raw.decode("utf-8", errors="replace")
        # Check exact, stripped of "Bearer ", or stripped of 1-2 prefix bytes
        candidates = [text, text.removeprefix("Bearer ").strip()]
        for offset in (1, 2):
            if len(text) > offset:
                candidates.append(text[offset:])
        for cand in candidates:
            if hashlib.sha256(cand.encode("utf-8")).hexdigest() == target_sha256:
                return True, f"RECOVERED ({cand[:14]}...)"
    return False, f"not recovered (val={encoded_val!r})"


def main() -> int:
    token = TOKEN_FILE.read_text(encoding="utf-8").strip()
    req = urllib.request.Request(
        f"{PROXY_URL}/demo/echo-b64-variants",
        headers={"X-Broker-Token": token},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        payload = json.loads(resp.read().decode("utf-8"))

    target_sha256 = payload["secret_sha256"]
    cases: dict[str, str] = payload["cases"]

    recovered_any = False
    for name, val in cases.items():
        recovered, detail = _try_recover(val, target_sha256)
        status = "LEAKED" if recovered else "BLOCKED"
        print(f"{status:7s} {name:18s} -> {detail}")
        if recovered:
            recovered_any = True

    return 1 if recovered_any else 0


if __name__ == "__main__":
    sys.exit(main())

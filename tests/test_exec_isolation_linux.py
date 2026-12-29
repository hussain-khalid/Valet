"""Linux separate-user isolation test (runs as agent user against live valetd)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import httpx
import pytest


def test_linux_separate_user_file_and_socket_isolation() -> None:
    if os.environ.get("VALET_LINUX_USER_ISOLATION_TEST") != "1":
        pytest.skip("set VALET_LINUX_USER_ISOLATION_TEST=1 on Linux with separate OS users")

    assert sys.platform.startswith("linux")
    vault_path = Path(os.environ["VALET_TEST_VAULT_PATH"])
    policy_path = Path(os.environ["VALET_TEST_POLICY_PATH"])
    passphrase_path = Path(os.environ["VALET_TEST_PASSPHRASE_PATH"])
    audit_path = Path(os.environ["VALET_TEST_AUDIT_PATH"])
    token_path = Path(os.environ["VALET_TEST_TOKEN_PATH"])
    socket_path = Path(os.environ["VALET_TEST_SOCKET_PATH"])

    # 1. Agent user MUST get PermissionError on vault, policy, passphrase, and audit log
    for forbidden in (vault_path, policy_path, passphrase_path, audit_path):
        with pytest.raises(PermissionError):
            forbidden.read_text(encoding="utf-8")

    # 2. Agent user CAN read its own session token
    token = token_path.read_text(encoding="utf-8").strip()
    assert len(token) > 10

    # 3. Agent user talks to live valetd over Unix socket:
    #    - exec is refused (isolated mode is proxy-only)
    #    - disallowed host is refused (403)
    transport = httpx.HTTPTransport(uds=str(socket_path))
    with httpx.Client(transport=transport, base_url="http://localhost", timeout=5.0) as client:
        r_exec = client.post(
            "/_valet/exec/stripe",
            headers={"X-Broker-Token": token},
            json={"argv": ["echo", "hi"]},
        )
        assert r_exec.status_code == 403
        assert "isolated" in r_exec.text.lower()

        r_bad_host = client.get(
            "/stripe/v1/charges",
            headers={"X-Broker-Token": token, "X-Broker-Host": "evil.com"},
        )
        assert r_bad_host.status_code == 403

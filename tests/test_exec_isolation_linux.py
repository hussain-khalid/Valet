"""Linux integration test with real separate OS users for agent and exec child."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from valet.config import PolicyConfig
from valet.execwrap import ExecConfig, run_exec
from valet.vault import EncryptedFileBackend, Vault


@pytest.mark.skipif(
    not sys.platform.startswith("linux") or os.geteuid() != 0,
    reason="requires Linux root to drop privileges to real separate OS users",
)
def test_linux_real_separate_users_cannot_read_vault_or_policy(tmp_path: Path) -> None:
    # Create a private directory owned by root (0700) holding vault + policy
    valet_dir = tmp_path / "valet_private"
    valet_dir.mkdir(mode=0o700)
    os.chmod(valet_dir, 0o700)

    vault_path = valet_dir / "vault.enc"
    v = Vault(
        backend=EncryptedFileBackend(
            vault_path=vault_path,
            passphrase_provider=lambda _c: "linux-test-pw",
        )
    )
    v.store("stripe", "sk_test_FAKE_linux_sep_user_12345")
    os.chmod(vault_path, 0o600)

    policy_path = valet_dir / "policy.yaml"
    policy_path.write_text("version: 1\nstrict: false\naliases: {}\n", encoding="utf-8")
    os.chmod(policy_path, 0o600)

    nobody_uid = 65534
    nobody_gid = 65534

    # 1. Agent user (65534) gets PermissionError on vault & policy
    agent_probe = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                f"import sys; "
                f"open({str(vault_path)!r}).read()"
            ),
        ],
        user=nobody_uid,
        group=nobody_gid,
        extra_groups=[],
        capture_output=True,
        text=True,
    )
    assert agent_probe.returncode != 0
    assert "PermissionError" in agent_probe.stderr

    # 2. Exec child dropped to exec_uid=65534 also gets PermissionError on vault & policy
    py = sys.executable
    policy = PolicyConfig.model_validate(
        {
            "version": 1,
            "strict": False,
            "aliases": {
                "stripe": {
                    "exec": {
                        "env_name": "STRIPE_API_KEY",
                        "allowed_commands": [[py, "-c"]],
                    }
                }
            },
        }
    )
    cfg = ExecConfig(
        policy=policy,
        vault=v,
        strict=False,
        isolated=True,
        exec_uid=nobody_uid,
        exec_gid=nobody_gid,
        trusted_path=f"{Path(py).parent}:/usr/bin:/bin",
    )
    code = (
        f"for p in ({str(vault_path)!r}, {str(policy_path)!r}):\n"
        "    try:\n"
        "        open(p).read()\n"
        "        print('LEAKED:' + p)\n"
        "    except PermissionError:\n"
        "        print('DENIED:' + p)\n"
    )
    res = run_exec("stripe", [py, "-c", code], cfg)
    assert res.exit_code == 0
    assert f"DENIED:{vault_path}" in res.stdout
    assert f"DENIED:{policy_path}" in res.stdout
    assert "LEAKED:" not in res.stdout

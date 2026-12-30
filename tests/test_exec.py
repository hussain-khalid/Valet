"""Tests for `valet exec` wrapper."""

from __future__ import annotations

import base64
import os
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from valet import cli
from valet.audit import AuditLogger
from valet.config import PolicyConfig
from valet.execwrap import ExecConfig, ExecError, run_exec
from valet.vault import EncryptedFileBackend, Vault

_FAKE_SECRET = "sk_test_FAKE_exec_secret_55555"


def _make_exec_policy(py_bin: str) -> PolicyConfig:
    return PolicyConfig.model_validate(
        {
            "version": 1,
            "strict": False,
            "aliases": {
                "stripe": {
                    "exec": {
                        "env_name": "STRIPE_API_KEY",
                        "allowed_commands": [
                            [py_bin, "-c"],
                        ],
                    }
                }
            },
        }
    )


def _make_vault(tmp_path: Path) -> Vault:
    v = Vault(
        backend=EncryptedFileBackend(
            vault_path=tmp_path / "vault.enc",
            passphrase_provider=lambda _c: "test-pw",
        )
    )
    v.store("stripe", _FAKE_SECRET)
    return v


def test_allowed_command_runs_with_sanitized_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("UNRELATED_AGENT_VAR", "should_not_be_forwarded")
    py = sys.executable
    cfg = ExecConfig(
        policy=_make_exec_policy(py),
        vault=_make_vault(tmp_path),
        audit_logger=AuditLogger(log_path=tmp_path / "audit.jsonl"),
        trusted_path=f"{Path(py).parent}:/usr/bin:/bin",
        strict=False,
    )

    code = (
        "import os; "
        "assert os.environ.get('STRIPE_API_KEY', '').startswith('sk_test_FAKE_'); "
        "assert 'UNRELATED_AGENT_VAR' not in os.environ; "
        "print('ok')"
    )
    res = run_exec("stripe", [py, "-c", code], cfg)
    assert res.exit_code == 0
    assert res.stdout.strip() == "ok"


def test_refuses_shell_env_and_unlisted_commands(tmp_path: Path) -> None:
    py = sys.executable
    cfg = ExecConfig(
        policy=_make_exec_policy(py),
        vault=_make_vault(tmp_path),
        trusted_path=f"{Path(py).parent}:/usr/bin:/bin",
        strict=False,
    )

    for bad_cmd in (
        ["env"],
        ["printenv", "STRIPE_API_KEY"],
        ["sh", "-c", "echo $STRIPE_API_KEY"],
        ["bash", "-c", "echo $STRIPE_API_KEY"],
        [py, "-m", "http.server"],
        [],
    ):
        with pytest.raises(ExecError):
            run_exec("stripe", bad_cmd, cfg)


def test_path_hijack_ignored(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    evil_dir = tmp_path / "evil_bin"
    evil_dir.mkdir()
    fake_tool = evil_dir / "mytool"
    fake_tool.write_text("#!/bin/sh\necho HIJACKED\n", encoding="utf-8")
    os.chmod(fake_tool, 0o755)

    # Attacker prepends evil_dir to PATH
    monkeypatch.setenv("PATH", f"{evil_dir}:{os.environ.get('PATH', '')}")

    policy = PolicyConfig.model_validate(
        {
            "version": 1,
            "strict": False,
            "aliases": {
                "stripe": {
                    "exec": {
                        "env_name": "STRIPE_API_KEY",
                        "allowed_commands": [["mytool", "status"]],
                    }
                }
            },
        }
    )
    cfg = ExecConfig(
        policy=policy,
        vault=_make_vault(tmp_path),
        trusted_path="/usr/bin:/bin",
        strict=False,
    )
    with pytest.raises(ExecError):
        run_exec("stripe", ["mytool", "status"], cfg)


def test_scrubs_raw_and_encoded_secret_and_preserves_exit_code(tmp_path: Path) -> None:
    py = sys.executable
    cfg = ExecConfig(
        policy=_make_exec_policy(py),
        vault=_make_vault(tmp_path),
        trusted_path=f"{Path(py).parent}:/usr/bin:/bin",
        strict=False,
    )

    # Raw secret printed to stdout & stderr + non-zero exit code 42
    code_raw = (
        "import os, sys; "
        "k = os.environ['STRIPE_API_KEY']; "
        "print('out:' + k); "
        "print('err:' + k, file=sys.stderr); "
        "sys.exit(42)"
    )
    res_raw = run_exec("stripe", [py, "-c", code_raw], cfg)
    assert res_raw.exit_code == 42
    assert _FAKE_SECRET not in res_raw.stdout
    assert _FAKE_SECRET not in res_raw.stderr
    assert res_raw.stdout.strip() == "out:[REDACTED:stripe]"
    assert res_raw.stderr.strip() == "err:[REDACTED:stripe]"

    # Base64-encoded secret printed
    code_b64 = (
        "import base64, os; "
        "k = os.environ['STRIPE_API_KEY'].encode(); "
        "print(base64.b64encode(k).decode())"
    )
    res_b64 = run_exec("stripe", [py, "-c", code_b64], cfg)
    assert res_b64.exit_code == 0
    expected_b64 = base64.b64encode(_FAKE_SECRET.encode()).decode()
    assert expected_b64 not in res_b64.stdout
    assert res_b64.stdout.strip() == "[REDACTED:stripe]"


def test_timeout_and_output_cap(tmp_path: Path) -> None:
    py = sys.executable
    vault = _make_vault(tmp_path)
    policy = _make_exec_policy(py)

    cfg_timeout = ExecConfig(
        policy=policy,
        vault=vault,
        timeout_seconds=0.2,
        trusted_path=f"{Path(py).parent}:/usr/bin:/bin",
        strict=False,
    )
    with pytest.raises(ExecError, match="timed out"):
        run_exec("stripe", [py, "-c", "import time; time.sleep(2)"], cfg_timeout)

    cfg_cap = ExecConfig(
        policy=policy,
        vault=vault,
        max_output_bytes=64,
        trusted_path=f"{Path(py).parent}:/usr/bin:/bin",
        strict=False,
    )
    res_cap = run_exec("stripe", [py, "-c", "print('A' * 500)"], cfg_cap)
    assert res_cap.truncated is True
    assert len(res_cap.stdout) <= 64


def test_cli_exec_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    py = sys.executable
    policy_path = tmp_path / "policy.yaml"
    policy_path.write_text(
        f"""
version: 1
strict: false
aliases:
  stripe:
    exec:
      env_name: STRIPE_API_KEY
      allowed_commands:
        - ["{py}", "-c"]
""",
        encoding="utf-8",
    )
    test_vault = _make_vault(tmp_path)
    monkeypatch.setattr(cli, "_get_vault", lambda: test_vault)

    runner = CliRunner()
    res = runner.invoke(
        cli.app,
        [
            "exec",
            "--policy",
            str(policy_path),
            "--audit-log",
            str(tmp_path / "audit.jsonl"),
            "stripe",
            "--",
            py,
            "-c",
            "import os; print(os.environ['STRIPE_API_KEY'])",
        ],
    )
    assert res.exit_code == 0
    assert _FAKE_SECRET not in res.output
    assert "[REDACTED:stripe]" in res.output


def test_timeout_kills_entire_process_group(tmp_path: Path) -> None:
    import time

    py = sys.executable
    pid_file = tmp_path / "grandchild.pid"
    cfg = ExecConfig(
        policy=_make_exec_policy(py),
        vault=_make_vault(tmp_path),
        timeout_seconds=0.3,
        trusted_path=f"{Path(py).parent}:/usr/bin:/bin",
        strict=False,
    )

    code = (
        "import subprocess, sys, time; "
        f"p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
        f"open({str(pid_file)!r}, 'w').write(str(p.pid)); "
        "time.sleep(30)"
    )
    with pytest.raises(ExecError, match="timed out"):
        run_exec("stripe", [py, "-c", code], cfg)

    assert pid_file.exists()
    grandchild_pid = int(pid_file.read_text(encoding="utf-8").strip())
    # Give OS a brief moment to reap the killed grandchild
    deadline = time.monotonic() + 2.0
    alive = True
    while time.monotonic() < deadline:
        try:
            os.kill(grandchild_pid, 0)
            time.sleep(0.05)
        except ProcessLookupError:
            alive = False
            break
    assert not alive, f"grandchild process {grandchild_pid} survived timeout"


def test_output_cap_kills_process_group(tmp_path: Path) -> None:
    import time

    py = sys.executable
    pid_file = tmp_path / "cap_grandchild.pid"
    cfg = ExecConfig(
        policy=_make_exec_policy(py),
        vault=_make_vault(tmp_path),
        max_output_bytes=64,
        timeout_seconds=10.0,
        trusted_path=f"{Path(py).parent}:/usr/bin:/bin",
        strict=False,
    )

    code = (
        "import subprocess, sys, time; "
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
        f"open({str(pid_file)!r}, 'w').write(str(p.pid)); "
        "print('X' * 5000, flush=True); "
        "time.sleep(30)"
    )
    start = time.monotonic()
    res = run_exec("stripe", [py, "-c", code], cfg)
    elapsed = time.monotonic() - start
    assert elapsed < 5.0
    assert res.truncated is True

    grandchild_pid = int(pid_file.read_text(encoding="utf-8").strip())
    deadline = time.monotonic() + 2.0
    alive = True
    while time.monotonic() < deadline:
        try:
            os.kill(grandchild_pid, 0)
            time.sleep(0.05)
        except ProcessLookupError:
            alive = False
            break
    assert not alive, f"grandchild process {grandchild_pid} survived output cap"


def test_sigterm_kills_process_group(tmp_path: Path) -> None:
    import signal
    import threading
    import time

    py = sys.executable
    pid_file = tmp_path / "sig_grandchild.pid"
    # Generous timeout: on slow CI runners the vault PBKDF2 work and child
    # interpreter startup can take several seconds before the child writes
    # its pid file, and the SIGTERM must arrive inside this window.
    cfg = ExecConfig(
        policy=_make_exec_policy(py),
        vault=_make_vault(tmp_path),
        timeout_seconds=30.0,
        trusted_path=f"{Path(py).parent}:/usr/bin:/bin",
        strict=False,
    )

    previous_handler = signal.getsignal(signal.SIGTERM)

    def _send_sigterm() -> None:
        # run_exec installs its SIGTERM handler only after vault setup and
        # spawning the child; never fire before it is in place or pytest
        # itself would be killed by the default SIGTERM disposition.
        handler_deadline = time.monotonic() + 20.0
        while (
            signal.getsignal(signal.SIGTERM) == previous_handler
            and time.monotonic() < handler_deadline
        ):
            time.sleep(0.01)
        if signal.getsignal(signal.SIGTERM) == previous_handler:
            return
        # The child writes the pid file once the grandchild is running.
        pid_deadline = time.monotonic() + 15.0
        while not pid_file.exists() and time.monotonic() < pid_deadline:
            time.sleep(0.05)
        if not pid_file.exists():
            return
        os.kill(os.getpid(), signal.SIGTERM)

    t = threading.Thread(target=_send_sigterm, daemon=True)
    t.start()

    code = (
        "import subprocess, sys, time; "
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
        f"open({str(pid_file)!r}, 'w').write(str(p.pid)); "
        "time.sleep(30)"
    )
    with pytest.raises(ExecError, match="signal"):
        run_exec("stripe", [py, "-c", code], cfg)

    grandchild_pid = int(pid_file.read_text(encoding="utf-8").strip())
    deadline = time.monotonic() + 2.0
    alive = True
    while time.monotonic() < deadline:
        try:
            os.kill(grandchild_pid, 0)
            time.sleep(0.05)
        except ProcessLookupError:
            alive = False
            break
    assert not alive, f"grandchild process {grandchild_pid} survived SIGTERM"


def test_denied_flags_enforced(tmp_path: Path) -> None:
    py = sys.executable
    policy = PolicyConfig.model_validate(
        {
            "version": 1,
            "strict": False,
            "aliases": {
                "stripe": {
                    "exec": {
                        "env_name": "STRIPE_API_KEY",
                        "allowed_commands": [
                            {
                                "argv": [py, "-c"],
                                "denied_flags": ["--output", "-o", "--template"],
                            }
                        ],
                    }
                }
            },
        }
    )
    cfg = ExecConfig(
        policy=policy,
        vault=_make_vault(tmp_path),
        trusted_path=f"{Path(py).parent}:/usr/bin:/bin",
        strict=False,
    )

    ok = run_exec("stripe", [py, "-c", "print('ok')"], cfg)
    assert ok.exit_code == 0

    for bad_args in (
        [py, "-c", "print(1)", "--output", "/tmp/out"],
        [py, "-c", "print(1)", "--output=/tmp/out"],
        [py, "-c", "print(1)", "-o", "/tmp/out"],
        [py, "-c", "print(1)", "-o/tmp/out"],
        [py, "-c", "print(1)", "--template", "{{.}}"],
    ):
        with pytest.raises(ExecError, match="denied"):
            run_exec("stripe", bad_args, cfg)

"""Tests for Phase 7d: container sidecar deployment manifests and live Docker integration."""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

import pytest
import yaml

_DEPLOY_DIR = Path(__file__).resolve().parent.parent / "deploy"


def test_compose_manifest_hardening_and_network_isolation() -> None:
    compose = yaml.safe_load((_DEPLOY_DIR / "docker-compose.yml").read_text(encoding="utf-8"))
    services = compose["services"]
    assert set(services.keys()) == {"valet", "agent"}

    valet = services["valet"]
    assert valet["read_only"] is True
    assert "ALL" in valet["cap_drop"]
    assert "no-new-privileges:true" in valet["security_opt"]
    assert valet["user"] != "0:0"
    assert valet.get("tmpfs"), "valet service must mount tmpfs for scratch paths"
    assert "vault_passphrase" in [
        s["source"] if isinstance(s, dict) else s for s in valet.get("secrets", [])
    ]

    agent = services["agent"]
    assert agent["read_only"] is True
    assert "ALL" in agent["cap_drop"]
    assert "no-new-privileges:true" in agent["security_opt"]
    assert agent["user"] != "0:0"
    assert agent["networks"] == ["valet_internal"]
    assert not agent.get("secrets"), "agent must never mount valet secrets"

    # Agent UID and GID must be distinct from Valet UID and GID
    valet_uid, valet_gid = str(valet["user"]).split(":")
    agent_uid, agent_gid = str(agent["user"]).split(":")
    assert agent_uid != valet_uid
    assert agent_gid != valet_gid

    # Neither service may use privileged, host network/pid, docker.sock, or non-loopback ports
    for svc_name, svc in services.items():
        assert not svc.get("privileged", False), f"{svc_name} must not be privileged"
        assert svc.get("network_mode") != "host", f"{svc_name} must not use host network"
        assert svc.get("pid") != "host", f"{svc_name} must not use host pid"
        vols = [str(v) for v in svc.get("volumes", [])]
        assert not any("docker.sock" in v for v in vols), f"{svc_name} must not mount docker.sock"
        for port in svc.get("ports", []):
            assert str(port).startswith("127.0.0.1:"), (
                f"{svc_name} published port {port!r} must bind to 127.0.0.1 only"
            )

    # Agent must never mount valet_vault or host valet config
    agent_vols = [str(v) for v in agent.get("volumes", [])]
    assert not any("valet_vault" in v for v in agent_vols)
    assert not any("daemon" in v or "policy" in v for v in agent_vols)

    # Supply chain: agent image pinned by sha256 digest
    assert "@sha256:" in agent["image"]

    # Session token is passed via mounted file, never an env var secret value
    assert agent["environment"]["VALET_TOKEN_FILE"] == "/run/valet/session.token"
    assert "VALET_SESSION_TOKEN" not in agent["environment"]

    # Internal network must have internal: true
    assert compose["networks"]["valet_internal"]["internal"] is True


def test_dockerfile_pinned_digest_and_hashed_requirements() -> None:
    dockerfile = (_DEPLOY_DIR / "Dockerfile").read_text(encoding="utf-8")
    assert "@sha256:" in dockerfile
    assert "--require-hashes" in dockerfile
    assert (_DEPLOY_DIR / "requirements.txt").exists()


def test_container_daemon_and_policy_configs_valid() -> None:
    from valet.config import load_daemon_config, load_policy

    dcfg = load_daemon_config(_DEPLOY_DIR / "daemon.container.yaml")
    assert dcfg.mode == "isolated"
    assert dcfg.container_mode is True
    assert dcfg.vault_passphrase_file == "/run/secrets/vault_passphrase"

    policy = load_policy(_DEPLOY_DIR / "policy.container.yaml")
    assert "anthropic" in policy.aliases
    assert "openai" in policy.aliases


def _require_docker() -> None:
    if shutil.which("docker") is None:
        pytest.skip("docker binary not available")
    # The Docker daemon may still be starting (e.g. fresh CI runner boot):
    # probe with retries before deciding it is unavailable.
    deadline = time.monotonic() + 90.0
    last_error: str = "unknown"
    while True:
        try:
            probe = subprocess.run(
                ["docker", "info"], capture_output=True, text=True, timeout=15
            )
        except subprocess.TimeoutExpired as exc:
            last_error = f"docker info timed out: {exc}"
        else:
            if probe.returncode == 0:
                return
            last_error = probe.stderr.strip() or f"exit {probe.returncode}"
        if time.monotonic() >= deadline:
            pytest.skip(f"docker daemon is not running: {last_error}")
        time.sleep(2.0)


def _ensure_secret_owned_by_valet(path: Path) -> None:
    """Compose file secrets bind-mount host ownership on Linux.

    The compose file's uid/gid/mode fields are Swarm-only and ignored for
    file-backed secrets outside Swarm, so the host file must be readable by
    the container's valet user (10001:10001).
    """
    if not sys.platform.startswith("linux"):
        return
    st = path.stat()
    if (st.st_uid, st.st_gid) == (10001, 10001):
        return
    if os.geteuid() == 0:
        os.chown(path, 10001, 10001)
        return
    sudo = shutil.which("sudo")
    cmd = ["chown", "10001:10001", str(path)]
    if sudo is None:
        pytest.fail(
            f"secret file {path} must be owned by 10001:10001; run: sudo {' '.join(cmd)}"
        )
    proc = subprocess.run(
        [sudo, "-n", *cmd],
        capture_output=True,
        text=True,
        timeout=15,
    )
    if proc.returncode != 0:
        pytest.fail(
            f"secret file {path} must be owned by 10001:10001; run: sudo {' '.join(cmd)}\n"
            f"sudo stderr: {proc.stderr.strip()}"
        )


@pytest.mark.integration
def test_container_sidecar_live_isolation_and_e2e_scrubbing(tmp_path: Path) -> None:
    _require_docker()

    secret_file = _DEPLOY_DIR / "secrets" / "vault_passphrase"
    created_secret = False
    if not secret_file.exists():
        secret_file.write_text("integration-test-passphrase-123\n", encoding="utf-8")
        os.chmod(secret_file, 0o400)
        created_secret = True
    # Read the passphrase while it is still readable by the current user:
    # _ensure_secret_owned_by_valet hands the file to container uid 10001,
    # after which only root can read it.
    pw = secret_file.read_text(encoding="utf-8").strip()
    _ensure_secret_owned_by_valet(secret_file)

    policy_file = _DEPLOY_DIR / "policy.container.yaml"
    orig_policy_text = policy_file.read_text(encoding="utf-8")
    echo_policy_text = (
        orig_policy_text.rstrip()
        + """
  echo:
    allowed_hosts: ["httpbin.org"]
    inject:
      type: header
      name: Authorization
      format: "Bearer {secret}"
"""
    )
    policy_file.write_text(echo_policy_text, encoding="utf-8")

    compose_file = _DEPLOY_DIR / "docker-compose.yml"
    fake_secret = "sk_test_FAKE_e2e_docker_987654"
    variants = [
        fake_secret,
        base64.b64encode(fake_secret.encode()).decode("ascii"),
        fake_secret.encode().hex(),
        urllib.parse.quote(fake_secret, safe=""),
    ]

    try:
        subprocess.run(
            ["docker", "compose", "-f", str(compose_file), "up", "-d", "--build"],
            check=True,
            capture_output=True,
            text=True,
            timeout=240,
        )

        # 1. Run verify_isolation.sh
        verify = subprocess.run(
            [str(_DEPLOY_DIR / "verify_isolation.sh")],
            check=False,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert verify.returncode == 0, (
            f"verify_isolation.sh failed with exit {verify.returncode}\n"
            f"stdout:\n{verify.stdout}\n"
            f"stderr:\n{verify.stderr}"
        )
        assert "PASS:" in verify.stdout

        # 2. Add fake secret for `echo` via interactive PTY inside valet container
        add_script = (
            "import pty, os\n"
            "pid, fd = pty.fork()\n"
            "if pid == 0:\n"
            "    os.execvp('valet', ['valet', 'admin', 'add', 'echo'])\n"
            "buf = b''\n"
            "sent_s = sent_p1 = sent_p2 = False\n"
            "while True:\n"
            "    try:\n"
            "        c = os.read(fd, 1024)\n"
            "    except OSError:\n"
            "        break\n"
            "    if not c:\n"
            "        break\n"
            "    buf += c\n"
            "    if b'Enter secret' in buf and not sent_s:\n"
            f"        os.write(fd, {fake_secret.encode()!r} + b'\\n'); sent_s = True\n"
            "    elif b'Confirm vault passphrase' in buf and not sent_p2:\n"
            f"        os.write(fd, {pw.encode()!r} + b'\\n'); sent_p2 = True\n"
            "    elif b'Vault passphrase' in buf and not sent_p1:\n"
            f"        os.write(fd, {pw.encode()!r} + b'\\n'); sent_p1 = True\n"
            "_, st = os.waitpid(pid, 0)\n"
            "code = os.waitstatus_to_exitcode(st)\n"
            "if code != 0:\n"
            "    os.write(2, buf)\n"
            "raise SystemExit(code)\n"
        )
        add_res = subprocess.run(
            [
                "docker",
                "compose",
                "-f",
                str(compose_file),
                "exec",
                "-T",
                "valet",
                "python3",
                "-c",
                add_script,
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert add_res.returncode == 0, (
            f"valet admin add failed with exit {add_res.returncode}\n"
            f"stdout:\n{add_res.stdout}\n"
            f"stderr:\n{add_res.stderr}"
        )

        # 3. Call /echo/headers, disallowed host, and ".." path from agent container
        agent_script = """
import http.client, json, urllib.request, urllib.error

token = open('/run/valet/session.token').read().strip()

req = urllib.request.Request('http://valet:8443/echo/headers', headers={'X-Broker-Token': token})
with urllib.request.urlopen(req, timeout=20) as r:
    body_ok = r.read().decode()
    status_ok = r.status

# Non-allowlisted host
try:
    urllib.request.urlopen(
        urllib.request.Request(
            'http://valet:8443/echo/headers',
            headers={'X-Broker-Token': token, 'X-Broker-Host': 'evil.com'},
        ),
        timeout=10,
    )
    status_bad_host = 200
except urllib.error.HTTPError as e:
    status_bad_host = e.code

# Raw ".." path (use http.client so client doesn't normalize it away)
conn = http.client.HTTPConnection('valet', 8443, timeout=10)
conn.request('GET', '/echo/v1/../headers', headers={'X-Broker-Token': token})
status_dotdot = conn.getresponse().status
conn.close()

print(json.dumps({
    'status_ok': status_ok,
    'body_ok': body_ok,
    'status_bad_host': status_bad_host,
    'status_dotdot': status_dotdot,
}))
"""
        res = subprocess.run(
            [
                "docker",
                "compose",
                "-f",
                str(compose_file),
                "exec",
                "-T",
                "agent",
                "python3",
                "-c",
                agent_script,
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=60,
        )
        out = json.loads(res.stdout.strip())
        assert out["status_ok"] == 200
        assert "[REDACTED:echo]" in out["body_ok"]
        for v in variants:
            assert v not in out["body_ok"]
        assert out["status_bad_host"] == 403
        assert out["status_dotdot"] == 400

        # 4. Verify audit log recorded decisions without secret
        audit_res = subprocess.run(
            [
                "docker",
                "compose",
                "-f",
                str(compose_file),
                "exec",
                "-T",
                "valet",
                "cat",
                "/var/lib/valet/audit.jsonl",
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=15,
        )
        for v in variants:
            assert v not in audit_res.stdout
        assert "httpbin.org/headers" in audit_res.stdout
        assert "host_not_allowlisted" in audit_res.stdout
        assert "invalid_path" in audit_res.stdout
    finally:
        policy_file.write_text(orig_policy_text, encoding="utf-8")
        subprocess.run(
            ["docker", "compose", "-f", str(compose_file), "down", "-v"],
            capture_output=True,
            timeout=60,
        )
        if created_secret and secret_file.exists():
            secret_file.unlink()

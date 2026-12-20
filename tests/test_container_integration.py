"""Tests for Phase 7d: container sidecar deployment manifests and live Docker integration."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

_DEPLOY_DIR = Path(__file__).resolve().parent.parent / "deploy"


def test_compose_manifest_hardening_and_network_isolation() -> None:
    compose = yaml.safe_load((_DEPLOY_DIR / "docker-compose.yml").read_text(encoding="utf-8"))
    services = compose["services"]
    assert set(services.keys()) == {"valet", "agent"}

    agent = services["agent"]
    assert agent["read_only"] is True
    assert "ALL" in agent["cap_drop"]
    assert "no-new-privileges:true" in agent["security_opt"]
    assert agent["user"] != "0:0"
    assert agent["networks"] == ["valet_internal"]

    # Agent must never mount valet_vault or host valet config
    agent_vols = [str(v) for v in agent.get("volumes", [])]
    assert not any("valet_vault" in v for v in agent_vols)
    assert not any("daemon" in v or "policy" in v for v in agent_vols)

    # Session token is passed via mounted file, never an env var secret value
    assert agent["environment"]["VALET_TOKEN_FILE"] == "/run/valet/session.token"
    assert "VALET_SESSION_TOKEN" not in agent["environment"]

    # Internal network must have internal: true
    assert compose["networks"]["valet_internal"]["internal"] is True


def test_container_daemon_and_policy_configs_valid() -> None:
    from valet.config import load_daemon_config, load_policy

    dcfg = load_daemon_config(_DEPLOY_DIR / "daemon.container.yaml")
    assert dcfg.mode == "isolated"
    assert dcfg.container_mode is True

    policy = load_policy(_DEPLOY_DIR / "policy.container.yaml")
    assert "anthropic" in policy.aliases
    assert "openai" in policy.aliases


@pytest.mark.integration
def test_container_sidecar_live_isolation() -> None:
    if shutil.which("docker") is None:
        pytest.skip("docker binary not available")

    probe = subprocess.run(
        ["docker", "info"], capture_output=True, text=True, timeout=5
    )
    if probe.returncode != 0:
        pytest.skip("docker daemon is not running")

    compose_file = _DEPLOY_DIR / "docker-compose.yml"
    try:
        subprocess.run(
            ["docker", "compose", "-f", str(compose_file), "up", "-d", "--build"],
            check=True,
            capture_output=True,
            text=True,
            timeout=180,
        )
        verify = subprocess.run(
            [str(_DEPLOY_DIR / "verify_isolation.sh")],
            check=True,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert "PASS:" in verify.stdout
    finally:
        subprocess.run(
            ["docker", "compose", "-f", str(compose_file), "down", "-v"],
            capture_output=True,
            timeout=60,
        )

"""Validation tests for the zero-key demo configuration and compose manifest."""

from __future__ import annotations

from pathlib import Path

import yaml

from valet.config import load_daemon_config, load_policy

_DEMO_DIR = Path(__file__).resolve().parent.parent / "demo"


def test_demo_policy_and_daemon_config_valid() -> None:
    policy = load_policy(_DEMO_DIR / "policy.yaml")
    assert policy.strict is True
    assert "demo" in policy.aliases
    assert policy.aliases["demo"].allowed_hosts == ["upstream"]

    dcfg = load_daemon_config(_DEMO_DIR / "daemon.yaml")
    assert dcfg.mode == "isolated"
    assert dcfg.container_mode is True
    assert dcfg.strict is True


def test_demo_compose_keeps_valet_and_agent_hardening() -> None:
    compose = yaml.safe_load((_DEMO_DIR / "docker-compose.yml").read_text(encoding="utf-8"))
    services = compose["services"]
    networks = compose["networks"]

    assert networks["valet_internal"]["internal"] is True
    assert set(services["agent"]["networks"]) == {"valet_internal"}

    for svc_name in ("valet", "agent"):
        svc = services[svc_name]
        assert svc["read_only"] is True
        assert "ALL" in svc["cap_drop"]
        assert "no-new-privileges:true" in svc["security_opt"]
        assert svc["user"] != "0:0"

    assert services["valet"]["user"] != services["agent"]["user"]
    agent_vols = "\n".join(str(v) for v in services["agent"]["volumes"])
    assert "valet_vault" not in agent_vols
    assert "demo_certs" not in agent_vols
    assert (_DEMO_DIR / "run_demo.sh").exists()
    assert (_DEMO_DIR / "agent_checks.py").exists()
    assert (_DEMO_DIR / "upstream.py").exists()

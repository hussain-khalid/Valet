"""Tests for `valet init` and `valet audit` CLI commands."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from valet.cli import app
from valet.config import load_daemon_config, load_policy

_RUNNER = CliRunner()


def test_valet_init_scaffolds_valid_configs_for_targets(tmp_path: Path) -> None:
    for target, expected_hint in (
        ("claude-code", "ANTHROPIC_BASE_URL"),
        ("cursor", "mcpServers"),
        ("docker", "docker compose"),
    ):
        out_dir = tmp_path / target
        res = _RUNNER.invoke(app, ["init", "--for", target, "--dir", str(out_dir)])
        assert res.exit_code == 0, res.output
        assert expected_hint in res.output

        policy = load_policy(out_dir / "policy.yaml")
        assert policy.strict is True
        assert "anthropic" in policy.aliases

        dcfg = load_daemon_config(out_dir / "daemon.yaml")
        assert dcfg.mode == "isolated"
        assert dcfg.strict is True
        assert dcfg.container_mode is (target == "docker")


def test_valet_init_refuses_overwrite_without_force(tmp_path: Path) -> None:
    out_dir = tmp_path / "proj"
    res1 = _RUNNER.invoke(app, ["init", "--for", "claude-code", "--dir", str(out_dir)])
    assert res1.exit_code == 0

    res2 = _RUNNER.invoke(app, ["init", "--for", "claude-code", "--dir", str(out_dir)])
    assert res2.exit_code != 0

    res3 = _RUNNER.invoke(
        app, ["init", "--for", "claude-code", "--dir", str(out_dir), "--force"]
    )
    assert res3.exit_code == 0


def test_valet_audit_formats_entries_and_respects_limit(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    entries = [
        {
            "timestamp": "2026-12-30T07:00:00+00:00",
            "alias": "demo",
            "mode": "http",
            "target": "upstream/one",
            "status": 200,
            "caller": "session",
            "decision": "allowed",
        },
        {
            "timestamp": "2026-12-30T07:00:01+00:00",
            "alias": "demo",
            "mode": "http",
            "target": "upstream/two",
            "status": 200,
            "caller": "session",
            "decision": "allowed",
        },
        {
            "timestamp": "2026-12-30T07:00:02+00:00",
            "alias": "evil",
            "mode": "http",
            "target": "/steal",
            "status": 404,
            "caller": "session",
            "decision": "denied",
            "reason": "unknown_alias",
        },
    ]
    log_path.write_text("\n".join(json.dumps(e) for e in entries) + "\n", encoding="utf-8")

    res = _RUNNER.invoke(app, ["audit", "--log", str(log_path), "--limit", "2"])
    assert res.exit_code == 0, res.output
    assert "upstream/one" not in res.output
    assert "upstream/two" in res.output
    assert "DENIED" in res.output
    assert "unknown_alias" in res.output

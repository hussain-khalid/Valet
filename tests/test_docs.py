"""Tests for Phase 7g: documentation, threat model, and SECURITY.md."""

from __future__ import annotations

from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent


def test_readme_contains_mode_table_positioning_and_future_work() -> None:
    readme = (_ROOT / "README.md").read_text(encoding="utf-8")
    assert (
        "Dev mode stops accidental leaks and naive prompt injection; "
        "isolated mode keeps secrets out of the agent's reach entirely."
    ) in readme
    assert "compat/dev" in readme
    for heading in ("## Deployment Modes", "### Which mode should I use?", "## Future Work"):
        assert heading in readme
    for item in ("gVisor", "Kata", "Firecracker", "Remote / hosted broker", "Hardware-backed"):
        assert item in readme


def test_security_md_exists_with_disclosure_contact() -> None:
    sec = (_ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "Reporting a Vulnerability" in sec
    assert "security@" in sec

"""Tests for Phase 7e: systemd/launchd host service units and install script."""

from __future__ import annotations

import configparser
import plistlib
import subprocess
from pathlib import Path

_DEPLOY_DIR = Path(__file__).resolve().parent.parent / "deploy"


def test_systemd_service_and_socket_units_hardening() -> None:
    service_path = _DEPLOY_DIR / "systemd" / "valetd.service"
    socket_path = _DEPLOY_DIR / "systemd" / "valetd.socket"
    tmpfiles_path = _DEPLOY_DIR / "tmpfiles.d" / "valet.conf"
    assert service_path.exists()
    assert socket_path.exists()
    assert tmpfiles_path.exists()
    assert tmpfiles_path.read_text(encoding="utf-8").strip() == (
        "d /run/valet 2750 valet valet-agent -"
    )

    svc_cfg = configparser.ConfigParser(interpolation=None)
    svc_cfg.optionxform = str  # type: ignore[assignment]
    svc_cfg.read_string(service_path.read_text(encoding="utf-8"))

    svc = svc_cfg["Service"]
    assert svc["User"] == "valet"
    assert svc["Group"] == "valet"
    assert svc["LimitMEMLOCK"] == "infinity"
    assert "AmbientCapabilities" not in svc
    assert "CapabilityBoundingSet" not in svc
    assert svc["NoNewPrivileges"] == "yes"
    assert svc["ProtectSystem"] == "strict"
    assert svc["ProtectHome"] == "yes"
    assert svc["PrivateTmp"] == "yes"
    assert svc["UMask"] == "0077"
    assert "/var/lib/valet" in svc["ReadWritePaths"]
    assert "valetd" in svc["ExecStart"]
    assert "valetd.socket" in svc_cfg["Unit"]["After"]

    sock_cfg = configparser.ConfigParser(interpolation=None)
    sock_cfg.optionxform = str  # type: ignore[assignment]
    sock_cfg.read_string(socket_path.read_text(encoding="utf-8"))

    sock = sock_cfg["Socket"]
    assert sock["Service"] == "valetd.service"
    assert sock["SocketUser"] == "valet"
    assert sock["SocketGroup"] == "valet-agent"
    assert sock["SocketMode"] == "0660"
    assert sock["DirectoryMode"] == "2750"
    assert sock["ListenStream"].endswith("valet.sock")
    assert sock["ListenStream"] == "/run/valet/valet.sock"


def test_launchd_plist_valid_and_runs_as_service_user() -> None:
    plist_path = _DEPLOY_DIR / "launchd" / "com.valet.valetd.plist"
    assert plist_path.exists()

    data = plistlib.loads(plist_path.read_bytes())
    assert data["Label"] == "com.valet.valetd"
    assert data["UserName"] == "_valet"
    assert data["GroupName"] == "_valet"
    assert data["Umask"] == 0o077
    assert any("valetd" in str(arg) for arg in data["ProgramArguments"])


def test_install_script_dry_run_and_docs() -> None:
    import sys

    install_sh = _DEPLOY_DIR / "install.sh"
    install_md = _DEPLOY_DIR / "install.md"
    policy_host = _DEPLOY_DIR / "policy.host.yaml"
    assert install_sh.exists()
    assert install_md.exists()
    assert policy_host.exists()

    res = subprocess.run(
        ["bash", str(install_sh), "--dry-run"],
        check=True,
        capture_output=True,
        text=True,
    )
    assert "valet" in res.stdout
    assert "0700" in res.stdout
    assert "2750" in res.stdout

    install_text = install_sh.read_text(encoding="utf-8")
    assert "valet-agent" in install_text
    assert "02750" in install_text
    assert "tmpfiles.d/valet.conf" in install_text
    assert "/etc/systemd/system/valetd.service" in install_text
    assert "/etc/systemd/system/valetd.socket" in install_text
    assert "/usr/local/bin/valetd" in install_text
    assert "/etc/valet/daemon.yaml" in install_text
    assert "/etc/valet/vault_passphrase" in install_text
    assert "Keeping existing passphrase file" in install_text
    assert "Keeping existing daemon config" in install_text
    assert "Keeping existing policy" in install_text
    assert "refusing to generate a new passphrase for an existing vault" in install_text

    if sys.platform.startswith("linux"):
        assert "/etc/tmpfiles.d/valet.conf" in res.stdout
        assert "/etc/systemd/system/valetd.service" in res.stdout
        assert "/etc/valet/vault_passphrase" in res.stdout
        assert "/usr/local/bin/valetd" in res.stdout

    doc_text = install_md.read_text(encoding="utf-8")
    assert "kernel.yama.ptrace_scope" in doc_text
    assert "uninstall" in doc_text.lower()
    assert "vault_passphrase_file" in doc_text
    assert "/etc/valet/vault_passphrase" in doc_text
    assert "tmpfiles.d/valet.conf" in doc_text
    assert "--agent-user" in doc_text

    from valet.config import load_policy

    policy = load_policy(policy_host)
    assert policy.strict is True
    assert {"anthropic", "openai", "github", "stripe"} <= set(policy.aliases)

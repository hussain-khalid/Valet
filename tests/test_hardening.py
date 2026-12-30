"""Tests for Phase 7b: daemon process hardening and startup self-checks."""

from __future__ import annotations

import logging
import os
import resource
import sys
from pathlib import Path

import pytest

from valet.config import DaemonConfig
from valet.daemon import DaemonError, apply_process_hardening, verify_isolated_file_permissions


def test_process_hardening_sets_core_limit_and_umask(tmp_path: Path) -> None:
    orig_umask = os.umask(0o022)
    orig_core = resource.getrlimit(resource.RLIMIT_CORE)
    try:
        apply_process_hardening(enable_ptrace_deny=False)
        assert resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)
        cur_umask = os.umask(0o077)
        os.umask(cur_umask)
        assert cur_umask == 0o077
    finally:
        os.umask(orig_umask)
        try:
            resource.setrlimit(resource.RLIMIT_CORE, orig_core)
        except (OSError, ValueError):
            pass


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="PR_SET_DUMPABLE is Linux-only")
def test_linux_prctl_dumpable_zero() -> None:
    import ctypes
    import ctypes.util

    apply_process_hardening(enable_ptrace_deny=False)
    assert resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)

    libc = ctypes.CDLL(ctypes.util.find_library("c"))
    # PR_GET_DUMPABLE == 3
    dumpable = libc.prctl(3, 0, 0, 0, 0)
    assert dumpable == 0


def test_mlockall_failure_logs_warning_and_continues(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    import valet.daemon as daemon_mod

    monkeypatch.setattr(daemon_mod, "_try_mlockall", lambda: False)
    with caplog.at_level(logging.WARNING, logger="valet.daemon"):
        apply_process_hardening(enable_ptrace_deny=False)
    assert any("mlockall" in rec.message.lower() for rec in caplog.records)


def test_isolated_self_check_rejects_bad_vault_audit_token_and_config_perms(
    private_tmp_path: Path,
) -> None:
    tmp_path = private_tmp_path
    policy_path = tmp_path / "policy.yaml"
    daemon_cfg_path = tmp_path / "daemon.yaml"
    vault_path = tmp_path / "vault.enc"
    audit_path = tmp_path / "audit.jsonl"
    token_path = tmp_path / "session.token"

    for p in (policy_path, daemon_cfg_path):
        p.write_text("version: 1\n", encoding="utf-8")
        os.chmod(p, 0o644)

    for p in (vault_path, audit_path, token_path):
        p.write_text("data", encoding="utf-8")
        os.chmod(p, 0o600)

    other_uid = os.getuid() + 1000
    dcfg = DaemonConfig(
        mode="isolated",
        socket_path=str(tmp_path / "valet.sock"),
        allowed_uids=[other_uid],
        policy_path=str(policy_path),
        audit_log=str(audit_path),
        token_file=str(token_path),
    )

    # Clean state passes
    verify_isolated_file_permissions(
        dcfg=dcfg,
        daemon_config_path=daemon_cfg_path,
        vault_path=vault_path,
    )

    # 1. Vault file group/world-readable -> fails closed
    os.chmod(vault_path, 0o640)
    with pytest.raises(DaemonError, match="vault"):
        verify_isolated_file_permissions(
            dcfg=dcfg, daemon_config_path=daemon_cfg_path, vault_path=vault_path
        )
    os.chmod(vault_path, 0o600)

    # 2. Audit log group/world-writable -> fails closed
    os.chmod(audit_path, 0o620)
    with pytest.raises(DaemonError, match="audit"):
        verify_isolated_file_permissions(
            dcfg=dcfg, daemon_config_path=daemon_cfg_path, vault_path=vault_path
        )
    os.chmod(audit_path, 0o600)

    # 3. Token file group/world-readable -> fails closed
    os.chmod(token_path, 0o644)
    with pytest.raises(DaemonError, match="token"):
        verify_isolated_file_permissions(
            dcfg=dcfg, daemon_config_path=daemon_cfg_path, vault_path=vault_path
        )
    os.chmod(token_path, 0o600)

    # 4. Policy file group/world-writable -> fails closed
    os.chmod(policy_path, 0o664)
    with pytest.raises(DaemonError, match="policy"):
        verify_isolated_file_permissions(
            dcfg=dcfg, daemon_config_path=daemon_cfg_path, vault_path=vault_path
        )
    os.chmod(policy_path, 0o644)

    # 5. Daemon config group/world-writable -> fails closed
    os.chmod(daemon_cfg_path, 0o664)
    with pytest.raises(DaemonError, match="daemon config"):
        verify_isolated_file_permissions(
            dcfg=dcfg, daemon_config_path=daemon_cfg_path, vault_path=vault_path
        )
    os.chmod(daemon_cfg_path, 0o644)

    # 6. Vault owned by an allowed_uid -> fails closed
    same_uid_cfg = DaemonConfig(
        mode="isolated",
        socket_path=str(tmp_path / "valet.sock"),
        allowed_uids=[os.getuid()],
        policy_path=str(policy_path),
        audit_log=str(audit_path),
        token_file=str(token_path),
    )
    with pytest.raises(DaemonError, match="owned by"):
        verify_isolated_file_permissions(
            dcfg=same_uid_cfg, daemon_config_path=daemon_cfg_path, vault_path=vault_path
        )


def test_isolated_self_check_rejects_symlinks_and_writable_parent_dirs(
    private_tmp_path: Path,
) -> None:
    tmp_path = private_tmp_path
    state_dir = tmp_path / "state"
    state_dir.mkdir(mode=0o700)
    os.chmod(state_dir, 0o700)

    policy_path = state_dir / "policy.yaml"
    daemon_cfg_path = state_dir / "daemon.yaml"
    vault_path = state_dir / "vault.enc"
    audit_path = state_dir / "audit.jsonl"
    token_path = state_dir / "session.token"
    sock_path = state_dir / "valet.sock"

    for p in (policy_path, daemon_cfg_path):
        p.write_text("version: 1\n", encoding="utf-8")
        os.chmod(p, 0o644)
    for p in (vault_path, audit_path, token_path):
        p.write_text("data", encoding="utf-8")
        os.chmod(p, 0o600)

    other_uid = os.getuid() + 1000
    dcfg = DaemonConfig(
        mode="isolated",
        socket_path=str(sock_path),
        allowed_uids=[other_uid],
        policy_path=str(policy_path),
        audit_log=str(audit_path),
        token_file=str(token_path),
    )

    # 1. Symlinked vault file -> fails closed
    real_vault = state_dir / "real_vault.enc"
    real_vault.write_text("data", encoding="utf-8")
    os.chmod(real_vault, 0o600)
    vault_path.unlink()
    vault_path.symlink_to(real_vault)
    with pytest.raises(DaemonError, match="symlink"):
        verify_isolated_file_permissions(
            dcfg=dcfg, daemon_config_path=daemon_cfg_path, vault_path=vault_path
        )
    vault_path.unlink()
    real_vault.rename(vault_path)

    # 2. Group/world-writable parent directory -> fails closed
    os.chmod(state_dir, 0o775)
    with pytest.raises(DaemonError, match="directory"):
        verify_isolated_file_permissions(
            dcfg=dcfg, daemon_config_path=daemon_cfg_path, vault_path=vault_path
        )
    os.chmod(state_dir, 0o700)

    # 3. Parent directory owned by allowed_uid -> fails closed
    same_uid_cfg = DaemonConfig(
        mode="isolated",
        socket_path=str(sock_path),
        allowed_uids=[os.getuid()],
        policy_path=str(policy_path),
        audit_log=str(audit_path),
        token_file=str(token_path),
    )
    with pytest.raises(DaemonError, match="owned by"):
        verify_isolated_file_permissions(
            dcfg=same_uid_cfg, daemon_config_path=daemon_cfg_path, vault_path=vault_path
        )

    # 4. Sticky-bit world-writable directory (e.g. mode 0o1777) must STILL be rejected
    sticky_dir = tmp_path / "sticky"
    sticky_dir.mkdir()
    os.chmod(sticky_dir, 0o1777)
    sticky_vault = sticky_dir / "vault.enc"
    sticky_vault.write_text("data", encoding="utf-8")
    os.chmod(sticky_vault, 0o600)
    with pytest.raises(DaemonError, match="directory"):
        verify_isolated_file_permissions(
            dcfg=dcfg, daemon_config_path=daemon_cfg_path, vault_path=sticky_vault
        )


def test_vault_and_audit_reject_symlinks_via_nofollow(tmp_path: Path) -> None:
    from valet.audit import AuditLogger
    from valet.vault import EncryptedFileBackend, VaultError

    real_audit = tmp_path / "real_audit.jsonl"
    real_audit.write_text("", encoding="utf-8")
    link_audit = tmp_path / "link_audit.jsonl"
    link_audit.symlink_to(real_audit)
    logger = AuditLogger(log_path=link_audit)
    with pytest.raises(OSError):
        logger.log(
            alias="stripe",
            mode="http",
            target="/v1/charges",
            status=200,
            caller="test",
            decision="allowed",
        )

    real_vault = tmp_path / "real_vault.enc"
    real_vault.write_text("{}", encoding="utf-8")
    link_vault = tmp_path / "link_vault.enc"
    link_vault.symlink_to(real_vault)
    backend = EncryptedFileBackend(
        vault_path=link_vault, passphrase_provider=lambda _c: "test-pw"
    )
    with pytest.raises(VaultError):
        backend.retrieve("stripe")

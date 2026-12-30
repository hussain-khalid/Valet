"""Tests for `valet init` and `valet audit` CLI commands."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from valet import cli
from valet.cli import app
from valet.config import load_daemon_config, load_policy
from valet.vault import EncryptedFileBackend, Vault

_RUNNER = CliRunner()


def test_valet_init_scaffolds_valid_configs_for_targets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    cases = (
        (
            "claude-code",
            "valet run -- claude",
            "anthropic",
            "api.anthropic.com",
            "x-api-key",
            "{secret}",
        ),
        ("cursor", "mcpServers", "github", "api.github.com", "Authorization", "token {secret}"),
        ("docker", "docker compose", "anthropic", "api.anthropic.com", "x-api-key", "{secret}"),
    )
    for target, expected_hint, alias, host, header_name, header_format in cases:
        out_dir = tmp_path / target
        res = _RUNNER.invoke(app, ["init", "--for", target, "--dir", str(out_dir)])
        assert res.exit_code == 0, res.output
        assert expected_hint in res.output
        assert "Dev mode: not a security boundary" in res.output

        policy = load_policy(out_dir / "policy.yaml")
        assert policy.strict is True
        inject = policy.aliases[alias].inject
        assert inject is not None
        assert policy.aliases[alias].allowed_hosts == [host]
        assert (inject.type, inject.name, inject.format) == (
            "header",
            header_name,
            header_format,
        )

        dcfg = load_daemon_config(out_dir / "daemon.yaml")
        assert dcfg.mode == "dev"
        assert dcfg.strict is True
        assert Path(dcfg.policy_path) == (out_dir / "policy.yaml").resolve()
        assert dcfg.vault_passphrase_file is not None
        passphrase_path = Path(dcfg.vault_passphrase_file)
        assert passphrase_path.exists()
        assert passphrase_path.stat().st_mode & 0o777 == 0o600


def test_valet_init_refuses_overwrite_without_force(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    out_dir = tmp_path / "proj"
    res1 = _RUNNER.invoke(app, ["init", "--for", "claude-code", "--dir", str(out_dir)])
    assert res1.exit_code == 0
    dcfg = load_daemon_config(out_dir / "daemon.yaml")
    assert dcfg.vault_passphrase_file is not None
    passphrase_before = Path(dcfg.vault_passphrase_file).read_text(encoding="utf-8")

    res2 = _RUNNER.invoke(app, ["init", "--for", "claude-code", "--dir", str(out_dir)])
    assert res2.exit_code != 0

    res3 = _RUNNER.invoke(
        app, ["init", "--for", "claude-code", "--dir", str(out_dir), "--force"]
    )
    assert res3.exit_code == 0
    assert Path(dcfg.vault_passphrase_file).read_text(encoding="utf-8") == passphrase_before


def test_valet_init_prompts_for_key_hidden_and_stores_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    monkeypatch.setattr(cli, "_stdin_is_tty", lambda: True)
    prompts: list[str] = []
    secret = "sk-ant-api03-test-secret-123456"

    def fake_getpass(prompt: str) -> str:
        prompts.append(prompt)
        return secret

    monkeypatch.setattr(cli.getpass, "getpass", fake_getpass)
    out_dir = tmp_path / "proj" / ".valet"
    res = _RUNNER.invoke(app, ["init", "--for", "claude-code", "--dir", str(out_dir)])
    assert res.exit_code == 0, res.output
    assert prompts == ["Enter Anthropic API key (hidden; Enter to skip): "]
    assert secret not in res.output

    dcfg = load_daemon_config(out_dir / "daemon.yaml")
    assert dcfg.vault_passphrase_file is not None
    assert secret not in (out_dir / "daemon.yaml").read_text(encoding="utf-8")
    assert secret not in (out_dir / "policy.yaml").read_text(encoding="utf-8")
    vault = Vault(
        backend=EncryptedFileBackend(
            vault_path=tmp_path / "xdg" / "valet" / "vault.enc",
            passphrase_file=Path(dcfg.vault_passphrase_file),
        )
    )
    assert vault.retrieve("anthropic") == secret


def test_dev_mode_cli_reads_project_local_daemon_yaml(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    res = _RUNNER.invoke(app, ["init", "--for", "claude-code"])
    assert res.exit_code == 0, res.output
    assert (tmp_path / ".valet" / "daemon.yaml").exists()

    assert cli._default_daemon_config_path() == Path(".valet/daemon.yaml")
    assert cli._default_policy_path().resolve() == (
        tmp_path / ".valet" / "policy.yaml"
    ).resolve()
    dcfg = load_daemon_config(Path(".valet/daemon.yaml"))
    assert dcfg.mode == "dev"

    vault = cli._get_vault()
    assert isinstance(vault.backend, EncryptedFileBackend)
    vault.store("anthropic", "sk-ant-api03-local-123456")
    assert cli._get_vault().retrieve("anthropic") == "sk-ant-api03-local-123456"


def test_admin_add_new_alias_prompts_host_updates_policy_and_keeps_existing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    (tmp_path / "policy.yaml").write_text(
        """version: 1
strict: true
aliases:
  anthropic:
    allowed_hosts: ["api.anthropic.com"]
    inject:
      type: header
      name: x-api-key
      format: "{secret}"
""",
        encoding="utf-8",
    )
    test_vault = Vault(
        backend=EncryptedFileBackend(
            vault_path=tmp_path / "vault.enc",
            passphrase_provider=lambda _confirm: "pw",
        )
    )
    monkeypatch.setattr(cli, "_get_vault", lambda: test_vault)
    monkeypatch.setattr(cli, "_stdin_is_tty", lambda: True)
    secret = "sk-openai-test-secret-123456"
    monkeypatch.setattr(cli.getpass, "getpass", lambda _prompt: secret)

    res = _RUNNER.invoke(cli.app, ["admin", "add", "openai"], input="api.openai.com\n")
    assert res.exit_code == 0, res.output
    assert "Allowed API host for 'openai'" in res.output
    assert "Added alias 'openai'" in res.output
    assert secret not in res.output

    policy = load_policy(tmp_path / "policy.yaml")
    assert "anthropic" in policy.aliases
    openai = policy.aliases["openai"]
    assert openai.allowed_hosts == ["api.openai.com"]
    assert openai.inject is not None
    assert (openai.inject.type, openai.inject.name, openai.inject.format) == (
        "header",
        "Authorization",
        "Bearer {secret}",
    )
    assert test_vault.retrieve("openai") == secret

    # Existing alias: no host prompt, secret is stored.
    monkeypatch.setattr(cli.getpass, "getpass", lambda _prompt: "sk-ant-existing-123456")
    res_existing = _RUNNER.invoke(cli.app, ["admin", "add", "anthropic"], input="")
    assert res_existing.exit_code == 0, res_existing.output
    assert "Allowed API host" not in res_existing.output
    assert test_vault.retrieve("anthropic") == "sk-ant-existing-123456"

    # Invalid host is rejected and the policy is left untouched.
    before = (tmp_path / "policy.yaml").read_text(encoding="utf-8")
    res_bad = _RUNNER.invoke(
        cli.app, ["admin", "add", "badalias"], input="https://api.bad/v1\n"
    )
    assert res_bad.exit_code != 0
    assert "plain hostname" in res_bad.output
    assert (tmp_path / "policy.yaml").read_text(encoding="utf-8") == before
    assert test_vault.retrieve("badalias") is None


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

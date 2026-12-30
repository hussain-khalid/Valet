"""Tests for vault backends and CLI add/list/remove flow."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import keyring.backend
import keyring.backends.fail
import pytest
from typer.testing import CliRunner

from valet import cli
from valet.config import load_policy
from valet.vault import EncryptedFileBackend, KeyringBackend, Vault, VaultError


class _InMemoryKeyring(keyring.backend.KeyringBackend):
    priority = 10

    def __init__(self) -> None:
        self._store: dict[tuple[str, str], str] = {}

    def get_password(self, service: str, username: str) -> str | None:
        return self._store.get((service, username))

    def set_password(self, service: str, username: str, password: str) -> None:
        self._store[(service, username)] = password

    def delete_password(self, service: str, username: str) -> None:
        if (service, username) not in self._store:
            raise KeyError(username)
        del self._store[(service, username)]


def test_encrypted_file_backend_roundtrip(tmp_path: Path) -> None:
    vault_path = tmp_path / "vault.enc"
    backend = EncryptedFileBackend(
        vault_path=vault_path,
        passphrase_provider=lambda _confirm: "test-passphrase-123",
    )
    v = Vault(backend=backend)

    assert v.list_aliases() == []
    assert v.retrieve("stripe") is None

    v.store("stripe", "sk_test_FAKE_12345")
    assert v.list_aliases() == ["stripe"]
    assert v.retrieve("stripe") == "sk_test_FAKE_12345"

    # File permissions must be owner-only (0600)
    mode = stat.S_IMODE(os.stat(vault_path).st_mode)
    assert mode == 0o600

    # Secret must not appear in plaintext in the encrypted file
    raw_file = vault_path.read_text(encoding="utf-8")
    assert "sk_test_FAKE_12345" not in raw_file

    # Re-opening with a new instance using the same passphrase succeeds
    backend2 = EncryptedFileBackend(
        vault_path=vault_path,
        passphrase_provider=lambda _confirm: "test-passphrase-123",
    )
    assert Vault(backend=backend2).retrieve("stripe") == "sk_test_FAKE_12345"

    # Wrong passphrase fails closed
    bad_backend = EncryptedFileBackend(
        vault_path=vault_path,
        passphrase_provider=lambda _confirm: "wrong-passphrase",
    )
    with pytest.raises(VaultError):
        bad_backend.retrieve("stripe")

    assert v.remove("stripe") is True
    assert v.remove("stripe") is False
    assert v.list_aliases() == []


def test_keyring_backend_roundtrip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mem_kr = _InMemoryKeyring()
    monkeypatch.setattr(keyring, "get_keyring", lambda: mem_kr)
    monkeypatch.setattr(keyring, "set_password", mem_kr.set_password)
    monkeypatch.setattr(keyring, "get_password", mem_kr.get_password)
    monkeypatch.setattr(keyring, "delete_password", mem_kr.delete_password)

    backend = KeyringBackend(index_path=tmp_path / "aliases.json")
    v = Vault(backend=backend)
    v.store("github", "ghp_FAKE_abcdef")
    assert v.list_aliases() == ["github"]
    assert v.retrieve("github") == "ghp_FAKE_abcdef"

    # Index file must not contain the secret
    assert "ghp_FAKE_abcdef" not in (tmp_path / "aliases.json").read_text(encoding="utf-8")

    assert v.remove("github") is True
    assert v.list_aliases() == []
    assert v.retrieve("github") is None


def test_vault_falls_back_to_encrypted_file_when_keyring_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(keyring, "get_keyring", lambda: keyring.backends.fail.Keyring())
    v = Vault()
    assert isinstance(v.backend, EncryptedFileBackend)


def test_cli_add_list_remove_and_rejects_argv_and_piped_stdin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = CliRunner()
    test_vault = Vault(
        backend=EncryptedFileBackend(
            vault_path=tmp_path / "vault.enc",
            passphrase_provider=lambda _confirm: "pw",
        )
    )
    monkeypatch.setattr(cli, "_get_vault", lambda: test_vault)
    monkeypatch.chdir(tmp_path)

    # 1. Passing secret on argv is rejected
    res_argv = runner.invoke(cli.app, ["add", "stripe", "sk_test_FAKE_arg"])
    assert res_argv.exit_code != 0
    assert test_vault.list_aliases() == []

    # 2. Piped / non-TTY stdin is rejected
    monkeypatch.setattr(cli, "_stdin_is_tty", lambda: False)
    res_pipe = runner.invoke(cli.app, ["add", "stripe"], input="sk_test_FAKE_piped\n")
    assert res_pipe.exit_code != 0
    assert "interactive terminal" in res_pipe.output
    assert test_vault.list_aliases() == []

    # 3. Interactive TTY + getpass succeeds; new alias prompts for its host.
    monkeypatch.setattr(cli, "_stdin_is_tty", lambda: True)
    monkeypatch.setattr(cli.getpass, "getpass", lambda _prompt: "sk_test_FAKE_secret_999")
    res_add = runner.invoke(cli.app, ["add", "stripe"], input="api.stripe.com\n")
    assert res_add.exit_code == 0
    assert "sk_test_FAKE_secret_999" not in res_add.output
    policy = load_policy(tmp_path / "policy.yaml")
    assert policy.aliases["stripe"].allowed_hosts == ["api.stripe.com"]
    assert policy.aliases["stripe"].inject is not None
    assert policy.aliases["stripe"].inject.name == "Authorization"

    # 4. list prints aliases only, never secret values
    res_list = runner.invoke(cli.app, ["list"])
    assert res_list.exit_code == 0
    assert "stripe" in res_list.output
    assert "sk_test_FAKE_secret_999" not in res_list.output

    # 5. remove deletes alias
    res_rm = runner.invoke(cli.app, ["remove", "stripe"])
    assert res_rm.exit_code == 0
    assert test_vault.list_aliases() == []

    # 6. No raw secret getter command exists on CLI
    registered_commands = {cmd.name for cmd in cli.app.registered_commands}
    assert not registered_commands.intersection({"get", "show", "reveal", "export", "dump"})


def test_vault_and_cli_reject_short_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    test_vault = Vault(
        backend=EncryptedFileBackend(
            vault_path=tmp_path / "vault.enc",
            passphrase_provider=lambda _c: "pw",
        )
    )
    with pytest.raises(VaultError, match="8 bytes"):
        test_vault.store("stripe", "short_7")

    # The minimum is measured in UTF-8 bytes, not characters.
    with pytest.raises(VaultError, match="8 bytes"):
        test_vault.store("stripe", "ééé")
    test_vault.store("stripe", "éééé")
    test_vault.remove("stripe")

    runner = CliRunner()
    monkeypatch.setattr(cli, "_get_vault", lambda: test_vault)
    monkeypatch.setattr(cli, "_stdin_is_tty", lambda: True)
    monkeypatch.setattr(cli.getpass, "getpass", lambda _prompt: "short_7")
    monkeypatch.chdir(tmp_path)
    res = runner.invoke(cli.app, ["add", "stripe"], input="api.stripe.com\n")
    assert res.exit_code != 0
    assert "8 bytes" in res.output
    assert test_vault.list_aliases() == []


def test_vault_refuses_existing_short_secret_on_retrieve(tmp_path: Path) -> None:
    backend = EncryptedFileBackend(
        vault_path=tmp_path / "vault.enc",
        passphrase_provider=lambda _confirm: "pw",
    )
    backend._write_secrets({"legacy": "short_7"}, os.urandom(16), 1)
    test_vault = Vault(backend=backend)

    assert test_vault.list_aliases() == ["legacy"]
    with pytest.raises(VaultError, match="8 bytes"):
        test_vault.retrieve("legacy")
    with pytest.raises(VaultError, match="8 bytes"):
        test_vault.retrieve_all()
    assert test_vault.remove("legacy") is True


def test_encrypted_file_rejects_passphrase_env_vars_and_cli_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for env_var in ("VALET_PASSPHRASE", "CREDBROKER_PASSPHRASE", "VAULT_PASSPHRASE"):
        monkeypatch.setenv(env_var, "my-secret-passphrase-123")
        backend = EncryptedFileBackend(vault_path=tmp_path / "vault.enc")
        with pytest.raises(VaultError, match="environment"):
            backend.store("stripe", "sk_test_FAKE_123456")
        monkeypatch.delenv(env_var)

    # CLI must reject any --passphrase flag
    runner = CliRunner()
    res = runner.invoke(cli.app, ["add", "stripe", "--passphrase", "pw"])
    assert res.exit_code != 0


def test_passphrase_file_for_container_mode(tmp_path: Path) -> None:
    from valet.vault import read_passphrase_file

    pw_file = tmp_path / "vault_passphrase"
    pw_file.write_text("container-secret-passphrase-123\n", encoding="utf-8")
    os.chmod(pw_file, 0o400)

    assert read_passphrase_file(pw_file) == "container-secret-passphrase-123"

    # Group/world readable passphrase file must be rejected
    os.chmod(pw_file, 0o440)
    with pytest.raises(VaultError, match="mode"):
        read_passphrase_file(pw_file)
    os.chmod(pw_file, 0o400)

    # Symlinked passphrase file must be rejected
    link_pw = tmp_path / "link_pw"
    link_pw.symlink_to(pw_file)
    with pytest.raises(VaultError):
        read_passphrase_file(link_pw)

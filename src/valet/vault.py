"""Secret vault storage using OS keyring with encrypted-file fallback."""

from __future__ import annotations

import base64
import getpass
import json
import os
import re
import stat
import sys
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Protocol

import keyring
import keyring.backends.fail
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

_SERVICE_NAME = "valet"
_ALIAS_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_KDF_ITERATIONS = 600_000
MIN_SECRET_LENGTH = 8


class VaultError(Exception):
    """Raised on vault storage, decryption, or validation failures."""


def validate_alias(alias: str) -> str:
    """Validate that *alias* is a safe identifier."""
    if not _ALIAS_RE.match(alias):
        raise VaultError(f"invalid alias {alias!r}: must match ^[a-z0-9][a-z0-9_-]{{0,31}}$")
    return alias


def validate_secret(secret: str) -> str:
    """Validate that *secret* is at least 8 UTF-8 bytes."""
    size = len(secret.encode("utf-8"))
    if not secret or size < MIN_SECRET_LENGTH:
        raise VaultError(
            f"secret must be at least {MIN_SECRET_LENGTH} bytes (UTF-8); got {size} bytes"
        )
    return secret


def default_data_dir() -> Path:
    """Return the default user-local data directory for valet."""
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg) if xdg else Path.home() / ".local" / "share"
    return base / "valet"


def _ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def _write_private_file(path: Path, data: str) -> None:
    _ensure_private_dir(path.parent)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | nofollow, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise VaultError(f"vault file {path} is not a regular file")
        try:
            os.fchmod(fd, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(data)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def _read_private_file(path: Path) -> str:
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, os.O_RDONLY | nofollow)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise VaultError(f"vault file {path} is not a regular file")
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            return fh.read()
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


class VaultBackend(Protocol):
    """Internal storage backend interface for secrets."""

    def store(self, alias: str, secret: str) -> None: ...
    def retrieve(self, alias: str) -> str | None: ...
    def remove(self, alias: str) -> bool: ...
    def list_aliases(self) -> list[str]: ...


class KeyringBackend:
    """OS keychain backend with a local alias-name index (no secret values stored on disk)."""

    def __init__(self, index_path: Path | None = None, service_name: str = _SERVICE_NAME) -> None:
        self._service_name = service_name
        self._index_path = index_path or (default_data_dir() / "aliases.json")

    def _load_index(self) -> list[str]:
        if not self._index_path.exists():
            return []
        try:
            raw = json.loads(self._index_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise VaultError(f"failed to read alias index: {exc}") from exc
        if not isinstance(raw, list) or not all(isinstance(x, str) for x in raw):
            raise VaultError("corrupt alias index")
        return sorted(set(raw))

    def _save_index(self, aliases: list[str]) -> None:
        _write_private_file(self._index_path, json.dumps(sorted(set(aliases)), indent=2))

    def store(self, alias: str, secret: str) -> None:
        alias = validate_alias(alias)
        validate_secret(secret)
        try:
            keyring.set_password(self._service_name, alias, secret)
        except Exception as exc:
            raise VaultError("failed to store secret in OS keyring") from exc
        aliases = self._load_index()
        if alias not in aliases:
            aliases.append(alias)
            self._save_index(aliases)

    def retrieve(self, alias: str) -> str | None:
        alias = validate_alias(alias)
        try:
            value = keyring.get_password(self._service_name, alias)
        except Exception as exc:
            raise VaultError("failed to retrieve secret from OS keyring") from exc
        if value is not None:
            validate_secret(value)
        return value

    def remove(self, alias: str) -> bool:
        alias = validate_alias(alias)
        aliases = self._load_index()
        existed = alias in aliases
        try:
            existing = keyring.get_password(self._service_name, alias)
            if existing is not None:
                keyring.delete_password(self._service_name, alias)
                existed = True
        except Exception as exc:
            raise VaultError("failed to remove secret from OS keyring") from exc
        if alias in aliases:
            aliases.remove(alias)
            self._save_index(aliases)
        return existed

    def list_aliases(self) -> list[str]:
        return self._load_index()


def _derive_fernet_key(passphrase: str, salt: bytes, iterations: int = _KDF_ITERATIONS) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    return base64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8")))


_FORBIDDEN_PASSPHRASE_ENV_VARS = (
    "VALET_PASSPHRASE",
    "CREDBROKER_PASSPHRASE",
    "VAULT_PASSPHRASE",
)


def _reject_forbidden_passphrase_env_vars() -> None:
    for var in _FORBIDDEN_PASSPHRASE_ENV_VARS:
        if os.environ.get(var) is not None:
            raise VaultError(
                f"passphrase environment variable {var!r} is forbidden; "
                "use hidden terminal prompt, keychain entry, or container secret file"
            )


def read_passphrase_file(path: Path) -> str:
    """Read encrypted-vault passphrase from a 0400/0600 regular file (container mode)."""
    _reject_forbidden_passphrase_env_vars()
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, os.O_RDONLY | nofollow)
    except OSError as exc:
        raise VaultError(f"failed to open passphrase file {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise VaultError(f"passphrase file {path} is not a regular file")
        if st.st_uid != os.getuid():
            raise VaultError(f"passphrase file {path} must be owned by uid {os.getuid()}")
        mode = stat.S_IMODE(st.st_mode)
        if mode & (stat.S_IRWXG | stat.S_IRWXO | stat.S_IXUSR):
            raise VaultError(
                f"passphrase file {path} has unsafe mode {oct(mode)}; must be 0400 or 0600"
            )
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            pw = fh.read().rstrip("\r\n")
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    if not pw:
        raise VaultError(f"passphrase file {path} must not be empty")
    return pw


def _default_passphrase_prompt(confirm: bool) -> str:
    _reject_forbidden_passphrase_env_vars()
    if is_keyring_available():
        try:
            kc_pw = keyring.get_password(_SERVICE_NAME, "__vault_passphrase__")
            if kc_pw:
                return kc_pw
        except Exception:
            pass
    if not sys.stdin.isatty():
        raise VaultError(
            "encrypted vault passphrase requires an interactive terminal (TTY) or keychain entry"
        )
    pw = getpass.getpass("Vault passphrase: ")
    if not pw:
        raise VaultError("vault passphrase must not be empty")
    if confirm:
        pw2 = getpass.getpass("Confirm vault passphrase: ")
        if pw != pw2:
            raise VaultError("vault passphrases do not match")
    return pw


class EncryptedFileBackend:
    """Encrypted-file fallback using Fernet + PBKDF2-HMAC-SHA256."""

    def __init__(
        self,
        vault_path: Path | None = None,
        passphrase_provider: Callable[[bool], str] | None = None,
        passphrase_file: Path | None = None,
    ) -> None:
        self._vault_path = vault_path or (default_data_dir() / "vault.enc")
        if passphrase_provider is not None:
            self._passphrase_provider = passphrase_provider
        elif passphrase_file is not None:
            self._passphrase_provider = lambda _confirm: read_passphrase_file(passphrase_file)
        else:
            self._passphrase_provider = _default_passphrase_prompt
        self._cached_passphrase: str | None = None

    def _get_passphrase(self, confirm: bool) -> str:
        if self._cached_passphrase is not None:
            return self._cached_passphrase
        pw = self._passphrase_provider(confirm)
        if not pw:
            raise VaultError("vault passphrase must not be empty")
        self._cached_passphrase = pw
        return pw

    def _read_secrets(self) -> tuple[dict[str, str], bytes, int]:
        if not self._vault_path.exists():
            salt = os.urandom(16)
            return {}, salt, _KDF_ITERATIONS

        try:
            envelope = json.loads(_read_private_file(self._vault_path))
            salt = base64.b64decode(envelope["salt"])
            iterations = int(envelope["iterations"])
            ciphertext = envelope["ciphertext"].encode("utf-8")
        except (OSError, KeyError, ValueError, TypeError, json.JSONDecodeError) as exc:
            raise VaultError("failed to read encrypted vault file") from exc

        passphrase = self._get_passphrase(False)
        key = _derive_fernet_key(passphrase, salt, iterations)
        try:
            plaintext = Fernet(key).decrypt(ciphertext)
        except InvalidToken as exc:
            self._cached_passphrase = None
            raise VaultError("failed to decrypt vault: invalid passphrase or corrupt file") from exc

        try:
            data = json.loads(plaintext.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise VaultError("corrupt vault payload") from exc
        if not isinstance(data, dict):
            raise VaultError("corrupt vault payload")
        return {str(k): str(v) for k, v in data.items()}, salt, iterations

    def _write_secrets(self, secrets: dict[str, str], salt: bytes, iterations: int) -> None:
        passphrase = self._get_passphrase(not self._vault_path.exists())
        key = _derive_fernet_key(passphrase, salt, iterations)
        token = Fernet(key).encrypt(json.dumps(secrets).encode("utf-8")).decode("utf-8")
        envelope = {
            "version": 1,
            "kdf": "pbkdf2-sha256",
            "iterations": iterations,
            "salt": base64.b64encode(salt).decode("ascii"),
            "ciphertext": token,
        }
        _write_private_file(self._vault_path, json.dumps(envelope, indent=2))

    def store(self, alias: str, secret: str) -> None:
        alias = validate_alias(alias)
        validate_secret(secret)
        if self._vault_path.exists():
            secrets, salt, iterations = self._read_secrets()
        else:
            secrets, salt, iterations = {}, os.urandom(16), _KDF_ITERATIONS
        secrets[alias] = secret
        self._write_secrets(secrets, salt, iterations)

    def retrieve(self, alias: str) -> str | None:
        alias = validate_alias(alias)
        if not self._vault_path.exists():
            return None
        secrets, _, _ = self._read_secrets()
        value = secrets.get(alias)
        if value is not None:
            validate_secret(value)
        return value

    def remove(self, alias: str) -> bool:
        alias = validate_alias(alias)
        if not self._vault_path.exists():
            return False
        secrets, salt, iterations = self._read_secrets()
        if alias not in secrets:
            return False
        del secrets[alias]
        self._write_secrets(secrets, salt, iterations)
        return True

    def list_aliases(self) -> list[str]:
        if not self._vault_path.exists():
            return []
        secrets, _, _ = self._read_secrets()
        return sorted(secrets.keys())


def is_keyring_available() -> bool:
    """Return True if a usable OS keyring backend is configured."""
    try:
        kr = keyring.get_keyring()
    except Exception:
        return False
    if isinstance(kr, keyring.backends.fail.Keyring):
        return False
    return kr.priority > 0


class Vault:
    """High-level secret vault. Never exposes raw secrets to CLI output."""

    def __init__(self, backend: VaultBackend | None = None) -> None:
        if backend is not None:
            self._backend = backend
        elif is_keyring_available():
            self._backend = KeyringBackend()
        else:
            self._backend = EncryptedFileBackend()

    @property
    def backend(self) -> VaultBackend:
        return self._backend

    def store(self, alias: str, secret: str) -> None:
        validate_secret(secret)
        self._backend.store(alias, secret)

    def retrieve(self, alias: str) -> str | None:
        """Internal retrieval for proxy/exec modules only."""
        value = self._backend.retrieve(alias)
        if value is not None:
            try:
                validate_secret(value)
            except VaultError as exc:
                raise VaultError(
                    f"refusing to use stored secret for alias {alias!r}: {exc}"
                ) from exc
        return value

    def validate_existing_secrets(self) -> None:
        """Raise VaultError if any stored secret is shorter than the minimum."""
        for alias in self.list_aliases():
            self.retrieve(alias)

    def remove(self, alias: str) -> bool:
        return self._backend.remove(alias)

    def list_aliases(self) -> list[str]:
        return self._backend.list_aliases()

    def retrieve_all(self, aliases: Iterable[str] | None = None) -> dict[str, str]:
        """Internal bulk retrieval for scrubbing known secrets."""
        target_aliases = list(aliases) if aliases is not None else self.list_aliases()
        result: dict[str, str] = {}
        for alias in target_aliases:
            val = self.retrieve(alias)
            if val is not None:
                result[alias] = val
        return result

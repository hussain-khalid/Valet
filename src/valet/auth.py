"""Session token and Unix domain socket authentication helpers."""

from __future__ import annotations

import hmac
import os
import secrets
import stat
from pathlib import Path

from valet.vault import default_data_dir


def generate_session_token() -> str:
    """Generate a cryptographically random per-session token."""
    return secrets.token_urlsafe(32)


def write_session_token(token: str, path: Path | None = None) -> Path:
    """Write *token* to a user-only (0600) file and return its path."""
    token_path = path or (default_data_dir() / "session.token")
    token_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(token_path.parent, 0o700)
    except OSError:
        pass

    fd = os.open(token_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(token + "\n")
    try:
        os.chmod(token_path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    return token_path


def verify_session_token(provided: str | None, expected: str) -> bool:
    """Constant-time comparison for X-Broker-Token."""
    if not provided or not expected:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


def set_unix_socket_permissions(socket_path: Path) -> None:
    """Restrict Unix domain socket permissions to owner-only (0600)."""
    if socket_path.exists():
        os.chmod(socket_path, stat.S_IRUSR | stat.S_IWUSR)

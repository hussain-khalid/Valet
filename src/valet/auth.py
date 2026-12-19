"""Session token and Unix domain socket authentication helpers."""

from __future__ import annotations

import hmac
import os
import secrets
import socket
import stat
import struct
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from valet.vault import default_data_dir


@dataclass(frozen=True, slots=True)
class PeerCredentials:
    """OS peer credentials (uid, gid, pid) for a Unix domain socket connection."""

    uid: int
    gid: int
    pid: int | None = None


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


def set_unix_socket_permissions(socket_path: Path, mode: int = 0o660) -> None:
    """Restrict Unix domain socket permissions (default 0660 for group access)."""
    if socket_path.exists():
        os.chmod(socket_path, mode)


def get_peer_credentials(sock: socket.socket) -> PeerCredentials | None:
    """Retrieve OS peer credentials from a connected Unix domain socket."""
    if sock.family != socket.AF_UNIX:
        return None

    # Linux: SO_PEERCRED -> struct ucred { pid_t pid; uid_t uid; gid_t gid; }
    if sys.platform.startswith("linux") and hasattr(socket, "SO_PEERCRED"):
        try:
            raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            pid, uid, gid = struct.unpack("3i", raw)
            return PeerCredentials(uid=uid, gid=gid, pid=pid)
        except OSError:
            return None

    # macOS / BSD: getpeereid (LOCAL_PEERCRED)
    try:
        if hasattr(os, "getpeereid"):
            uid, gid = os.getpeereid(sock.fileno())  # type: ignore[attr-defined]
            return PeerCredentials(uid=uid, gid=gid, pid=None)
        if hasattr(socket, "SOL_LOCAL") and hasattr(socket, "LOCAL_PEERCRED"):
            # Fallback using LOCAL_PEERCRED (xucred: cr_version(u_int), cr_uid(uid_t), ...)
            raw = sock.getsockopt(
                socket.SOL_LOCAL, socket.LOCAL_PEERCRED, struct.calcsize("IIh16I")
            )
            _ver, uid, _ngroups, gid = struct.unpack("IIhI", raw[:14])
            return PeerCredentials(uid=uid, gid=gid, pid=None)
    except OSError:
        return None
    return None


def resolve_peer_credentials_from_scope(scope: Mapping[str, Any]) -> PeerCredentials | None:
    """Extract PeerCredentials from an ASGI scope's transport socket if available."""
    transport = scope.get("transport")
    if transport is not None and hasattr(transport, "get_extra_info"):
        sock = transport.get_extra_info("socket")
        if isinstance(sock, socket.socket):
            return get_peer_credentials(sock)
    return None

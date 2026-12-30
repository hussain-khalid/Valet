"""Session token and Unix domain socket authentication helpers."""

from __future__ import annotations

import ctypes
import ctypes.util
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
    gids: frozenset[int] = frozenset()

    def group_ids(self) -> frozenset[int]:
        """Return the peer's effective and supplementary group IDs when available."""
        return self.gids or frozenset({self.gid})


def generate_session_token() -> str:
    """Generate a cryptographically random per-session token."""
    return secrets.token_urlsafe(32)


def write_session_token(
    token: str, path: Path | None = None, *, mode: int = 0o600, gid: int | None = None
) -> Path:
    """Write *token* to a restricted file (default 0600) and return its path."""
    token_path = path or (default_data_dir() / "session.token")
    token_path.parent.mkdir(parents=True, exist_ok=True)
    dir_mode = 0o755 if (mode & stat.S_IROTH) else (0o750 if (mode & stat.S_IRGRP) else 0o700)
    try:
        parent_mode = os.stat(token_path.parent).st_mode
        target_dir_mode = dir_mode | (parent_mode & stat.S_ISGID)
        # Avoid a redundant chmod: an unprivileged process that is not a
        # member of the directory's group clears S_ISGID when chmod is called,
        # which would break group inheritance in /run/valet (2750).
        if stat.S_IMODE(parent_mode) != target_dir_mode:
            os.chmod(token_path.parent, target_dir_mode)
    except OSError:
        pass

    if gid is not None:
        try:
            if os.stat(token_path).st_gid != gid:
                # Recreate so the token inherits the setgid directory's group.
                os.unlink(token_path)
        except FileNotFoundError:
            pass
        except OSError:
            pass

    nofollow = getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(token_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | nofollow, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(token + "\n")
    if gid is not None:
        try:
            os.chown(token_path, -1, gid)
        except OSError:
            pass
    try:
        os.chmod(token_path, mode)
    except OSError:
        pass
    return token_path


def verify_session_token(provided: str | None, expected: str) -> bool:
    """Constant-time comparison for X-Broker-Token."""
    if not provided or not expected:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


def set_unix_socket_permissions(
    socket_path: Path, mode: int = 0o660, *, gid: int | None = None
) -> None:
    """Restrict Unix domain socket permissions (default 0660 for group access)."""
    if socket_path.exists():
        if gid is not None:
            try:
                os.chown(socket_path, -1, gid)
            except OSError:
                pass
        os.chmod(socket_path, mode)


def _read_linux_supplementary_gids(pid: int, uid: int | None = None) -> frozenset[int]:
    """Read a Linux peer's supplementary groups from /proc or the local user database."""
    try:
        with open(f"/proc/{pid}/status", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("Groups:"):
                    return frozenset(int(value) for value in line.split()[1:])
    except (OSError, ValueError):
        pass
    if uid is not None:
        try:
            import pwd

            entry = pwd.getpwuid(uid)
            return frozenset(os.getgrouplist(entry.pw_name, entry.pw_gid))
        except (KeyError, OSError):
            pass
    return frozenset()


def get_peer_credentials(sock: Any) -> PeerCredentials | None:
    """Retrieve OS peer credentials from a connected Unix domain socket."""
    if getattr(sock, "family", None) != socket.AF_UNIX:
        return None

    # Linux: SO_PEERCRED -> struct ucred { pid_t pid; uid_t uid; gid_t gid; }
    if sys.platform.startswith("linux") and hasattr(socket, "SO_PEERCRED"):
        try:
            raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            pid, uid, gid = struct.unpack("3i", raw)
            gids = _read_linux_supplementary_gids(pid, uid)
            return PeerCredentials(uid=uid, gid=gid, pid=pid, gids=gids or frozenset({gid}))
        except OSError:
            return None

    # macOS / BSD: libc getpeereid(int fd, uid_t *euid, gid_t *egid)
    try:
        libc_name = ctypes.util.find_library("c")
        if libc_name:
            libc = ctypes.CDLL(libc_name)
            if hasattr(libc, "getpeereid"):
                uid = ctypes.c_uint()
                gid = ctypes.c_uint()
                if libc.getpeereid(sock.fileno(), ctypes.byref(uid), ctypes.byref(gid)) == 0:
                    return PeerCredentials(uid=int(uid.value), gid=int(gid.value), pid=None)
    except (OSError, AttributeError):
        return None
    return None


def resolve_peer_credentials_from_scope(scope: Mapping[str, Any]) -> PeerCredentials | None:
    """Extract PeerCredentials from an ASGI scope if available."""
    direct = scope.get("valet.peer_creds")
    if isinstance(direct, PeerCredentials):
        return direct
    transport = scope.get("transport")
    if transport is not None and hasattr(transport, "get_extra_info"):
        sock = transport.get_extra_info("socket")
        if sock is not None:
            return get_peer_credentials(sock)
    return None

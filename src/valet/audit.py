"""Append-only JSONL audit logging (never logs secrets or bodies)."""

from __future__ import annotations

import json
import os
import stat
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from valet.scrubber import Scrubber
from valet.vault import default_data_dir


class AuditLogger:
    """Append-only JSONL audit logger for proxy and exec decisions."""

    def __init__(
        self,
        log_path: Path | None = None,
        known_secrets: Mapping[str, str] | Sequence[str] = (),
    ) -> None:
        self._log_path = log_path or (default_data_dir() / "audit.jsonl")
        self._scrubber = Scrubber(known_secrets)

    @property
    def log_path(self) -> Path:
        return self._log_path

    def log(
        self,
        *,
        alias: str,
        mode: Literal["http", "exec"],
        target: str,
        status: int | None,
        caller: str,
        decision: Literal["allowed", "denied"],
        reason: str | None = None,
    ) -> None:
        """Append a single audit event as JSONL. Never logs secrets or bodies."""
        self._log_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self._log_path.parent, 0o700)
        except OSError:
            pass

        entry: dict[str, object] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "alias": alias,
            "mode": mode,
            "target": self._scrubber.scrub(target),
            "status": status,
            "caller": caller,
            "decision": decision,
        }
        if reason is not None:
            entry["reason"] = self._scrubber.scrub(reason)

        fd = os.open(self._log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, separators=(",", ":")) + "\n")
        try:
            os.chmod(self._log_path, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass

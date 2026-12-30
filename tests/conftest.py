"""Shared pytest fixtures."""

from __future__ import annotations

import os
import shutil
import stat
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest


def _private_temp_parent() -> Path:
    """Find a temp parent whose ancestors satisfy isolated-mode directory checks."""
    for candidate in (Path.home(), Path.cwd()):
        try:
            resolved = candidate.resolve(strict=True)
        except OSError:
            continue
        if all(
            not (stat.S_IMODE(os.stat(parent).st_mode) & (stat.S_IWGRP | stat.S_IWOTH))
            for parent in (resolved, *resolved.parents)
        ):
            return resolved
    raise RuntimeError("could not find a non-group/world-writable temp parent")


@pytest.fixture
def private_tmp_path() -> Iterator[Path]:
    """Temporary directory whose ancestor directories pass isolated-mode checks."""
    path = Path(tempfile.mkdtemp(prefix="valet-test-", dir=_private_temp_parent()))
    os.chmod(path, 0o700)
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)

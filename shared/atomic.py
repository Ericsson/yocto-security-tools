# SPDX-License-Identifier: MIT
"""Atomic file writes: temp sibling file + os.replace().

Both helpers create the temp file with tempfile.mkstemp() in the target's
own parent directory (so the final os.replace() is a same-filesystem
rename), fsync it before replacing, and remove the temp file if anything
raises before the replace completes. mkstemp() always creates its file
with 0600 permissions regardless of umask; callers that need different
final permissions must chmod() the target themselves after the call.
"""
from __future__ import annotations

import contextlib
import os
import tempfile
from pathlib import Path


def atomic_write_text(path: Path | str, text: str, *, encoding: str = "utf-8") -> None:
    """Write ``text`` to ``path`` atomically via a temp sibling file.

    ``path``'s parent directory must already exist.
    """
    path = Path(path)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding=encoding) as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise


def atomic_write_bytes(path: Path | str, data: bytes) -> None:
    """Write ``data`` to ``path`` atomically via a temp sibling file.

    ``path``'s parent directory must already exist.
    """
    path = Path(path)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise

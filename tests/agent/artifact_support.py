# SPDX-License-Identifier: MIT
"""Test-only helpers for inspecting durable artifact directories.

These verify/recover helpers have no production caller: production code
only ever writes artifacts (via ``cve_agent.artifacts.RunArtifacts``) and
never re-reads or repairs them after the fact. They exist purely so tests
can assert on the on-disk artifact manifest and recover a truncated JSONL
transcript the way an operator tool might.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
from collections.abc import Sequence
from pathlib import Path

from cve_agent.artifacts import ArtifactError

MAX_ARTIFACT_MANIFEST_BYTES = 256 * 1024
MAX_ARTIFACT_MANIFEST_ENTRIES = 256
MAX_VERIFIED_ARTIFACT_BYTES = 64 * 1024 * 1024


def verify_artifact_manifest(
    directory: Path,
    required_names: Sequence[str] = (),
) -> bool:
    """Verify one complete, bounded, single-directory artifact manifest."""
    manifest_name = "artifact-manifest.sha256"
    manifest = _read_regular_file(
        directory / manifest_name, MAX_ARTIFACT_MANIFEST_BYTES)
    if manifest is None:
        return False
    try:
        lines = manifest.decode("ascii", errors="strict").splitlines()
    except UnicodeDecodeError:
        return False
    if not lines or len(lines) > MAX_ARTIFACT_MANIFEST_ENTRIES:
        return False

    expected: dict[str, str] = {}
    for line in lines:
        digest, separator, name = line.partition("  ")
        if (not separator or len(digest) != 64
                or any(character not in "0123456789abcdef" for character in digest)
                or not _safe_artifact_name(name) or name in expected):
            return False
        expected[name] = digest

    if any(not _safe_artifact_name(name) for name in required_names):
        return False
    if not set(required_names) <= set(expected):
        return False
    try:
        children = list(directory.iterdir())
    except OSError:
        return False
    actual = {child.name for child in children if child.name != manifest_name}
    if actual != set(expected):
        return False
    for name, digest in expected.items():
        content = _read_regular_file(
            directory / name, MAX_VERIFIED_ARTIFACT_BYTES)
        if content is None or hashlib.sha256(content).hexdigest() != digest:
            return False
    return True


def _safe_artifact_name(name: str) -> bool:
    return bool(
        name
        and name not in {".", "..", "artifact-manifest.sha256"}
        and "/" not in name
        and "\\" not in name
        and "\x00" not in name
        and name.isascii()
        and len(name) <= 255
    )


def _read_regular_file(path: Path, maximum_bytes: int) -> bytes | None:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError:
        return None
    try:
        before = os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or before.st_size > maximum_bytes):
            return None
        chunks = []
        remaining = maximum_bytes + 1
        while remaining:
            chunk = os.read(descriptor, min(64 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        content = b"".join(chunks)
        after = os.fstat(descriptor)
        if (len(content) != before.st_size
                or before.st_size != after.st_size
                or before.st_mtime_ns != after.st_mtime_ns
                or before.st_ctime_ns != after.st_ctime_ns):
            return None
        return content
    except OSError:
        return None
    finally:
        os.close(descriptor)


def recover_jsonl(path: Path) -> int:
    """Remove only an invalid trailing partial record; reject interior damage."""
    data = path.read_bytes()
    lines = data.splitlines(keepends=True)
    valid_bytes = 0
    for index, line in enumerate(lines):
        try:
            json.loads(line)
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            if index != len(lines) - 1:
                raise ArtifactError("durable transcript has interior corruption") from error
            descriptor = os.open(path, os.O_WRONLY)
            try:
                os.ftruncate(descriptor, valid_bytes)
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            return index
        valid_bytes += len(line)
    return len(lines)


__all__ = ["recover_jsonl", "verify_artifact_manifest"]

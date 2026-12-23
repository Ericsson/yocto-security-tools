# SPDX-License-Identifier: MIT
"""Tests for shared.atomic — temp sibling file + os.replace() helpers."""
import os
import stat

import pytest

from shared.atomic import atomic_write_bytes, atomic_write_text


class TestAtomicWriteText:
    def test_creates_new_file_with_contents(self, tmp_path):
        target = tmp_path / "out.json"

        atomic_write_text(target, "hello\n")

        assert target.read_text() == "hello\n"

    def test_replaces_existing_file(self, tmp_path):
        target = tmp_path / "out.json"
        target.write_text("old\n")

        atomic_write_text(target, "new\n")

        assert target.read_text() == "new\n"

    def test_honors_custom_encoding(self, tmp_path):
        target = tmp_path / "out.txt"

        atomic_write_text(target, "caf\u00e9", encoding="latin-1")

        assert target.read_bytes() == "caf\u00e9".encode("latin-1")

    def test_no_temp_file_left_behind_on_success(self, tmp_path):
        target = tmp_path / "out.json"

        atomic_write_text(target, "hello\n")

        assert [p.name for p in tmp_path.iterdir()] == ["out.json"]

    def test_cleans_up_temp_file_when_replace_fails(self, tmp_path, monkeypatch):
        target = tmp_path / "out.json"

        def _boom(*_args, **_kwargs):
            raise OSError("simulated replace failure")

        monkeypatch.setattr(os, "replace", _boom)

        with pytest.raises(OSError, match="simulated replace failure"):
            atomic_write_text(target, "hello\n")

        assert not target.exists()
        assert list(tmp_path.iterdir()) == []

    def test_cleans_up_temp_file_when_write_fails(self, tmp_path, monkeypatch):
        target = tmp_path / "out.json"
        real_fdopen = os.fdopen

        def _fdopen_then_fail(fd, *args, **kwargs):
            handle = real_fdopen(fd, *args, **kwargs)
            handle.write = lambda *_a, **_kw: (_ for _ in ()).throw(OSError("disk full"))
            return handle

        monkeypatch.setattr(os, "fdopen", _fdopen_then_fail)

        with pytest.raises(OSError, match="disk full"):
            atomic_write_text(target, "hello\n")

        assert not target.exists()
        assert list(tmp_path.iterdir()) == []

    def test_does_not_create_target_parent_directory(self, tmp_path):
        missing_parent = tmp_path / "missing"

        with pytest.raises(FileNotFoundError):
            atomic_write_text(missing_parent / "out.json", "hello\n")


class TestAtomicWriteBytes:
    def test_creates_new_file_with_contents(self, tmp_path):
        target = tmp_path / "out.bin"

        atomic_write_bytes(target, b"\x00\x01hello")

        assert target.read_bytes() == b"\x00\x01hello"

    def test_replaces_existing_file(self, tmp_path):
        target = tmp_path / "out.bin"
        target.write_bytes(b"old")

        atomic_write_bytes(target, b"new")

        assert target.read_bytes() == b"new"

    def test_cleans_up_temp_file_when_replace_fails(self, tmp_path, monkeypatch):
        target = tmp_path / "out.bin"

        def _boom(*_args, **_kwargs):
            raise OSError("simulated replace failure")

        monkeypatch.setattr(os, "replace", _boom)

        with pytest.raises(OSError, match="simulated replace failure"):
            atomic_write_bytes(target, b"data")

        assert not target.exists()
        assert list(tmp_path.iterdir()) == []

    def test_resulting_permissions_are_user_only(self, tmp_path):
        target = tmp_path / "out.bin"

        atomic_write_bytes(target, b"data")

        mode = stat.S_IMODE(target.stat().st_mode)
        assert mode == 0o600

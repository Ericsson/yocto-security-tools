# Copyright (C) 2026 Ericsson AB
# SPDX-License-Identifier: MIT
"""Tests for shared.plugins.load_plugins."""
from pathlib import Path

from shared.plugins import load_plugins


def _make_symlinked_plugin(tmp_path: Path, name: str) -> Path:
    """Create plugins/<name>.py as a symlink to a real file elsewhere."""
    real = tmp_path / 'real'
    real.mkdir()
    (real / f'{name}.py').write_text('LOADED = True\n', encoding='utf-8')
    plugins = tmp_path / 'plugins'
    plugins.mkdir()
    (plugins / f'{name}.py').symlink_to(real / f'{name}.py')
    return plugins


def test_symlinked_plugin_executes_by_default(tmp_path):
    """Extractor source plugins in extra/ are often symlinks; they must still run."""
    plugins = _make_symlinked_plugin(tmp_path, 'symrun')
    marker = tmp_path / 'ran'
    (tmp_path / 'real' / 'symrun.py').write_text(
        f'open({str(marker)!r}, "w").close()\n', encoding='utf-8')

    load_plugins(plugins, 'test_extra.')

    assert marker.exists()


def test_strict_files_rejects_symlinked_plugin(tmp_path):
    """The backend loader (strict_files=True) refuses symlinked plugin files."""
    plugins = _make_symlinked_plugin(tmp_path, 'symstrict')
    marker = tmp_path / 'ran'
    (tmp_path / 'real' / 'symstrict.py').write_text(
        f'open({str(marker)!r}, "w").close()\n', encoding='utf-8')

    load_plugins(plugins, 'test_extra.', strict_files=True)

    assert not marker.exists()


def test_underscore_files_are_skipped(tmp_path):
    """Files starting with '_' are config helpers, never executed."""
    marker = tmp_path / 'ran'
    (tmp_path / '_helper.py').write_text(
        f'open({str(marker)!r}, "w").close()\n', encoding='utf-8')

    load_plugins(tmp_path, 'test_extra.')

    assert not marker.exists()

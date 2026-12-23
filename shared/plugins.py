# Copyright (C) 2026 Ericsson AB
# SPDX-License-Identifier: MIT
"""Shared plugin auto-discovery for extra/ directory .py files.

Used by cve_metadata_extractor.sources (CVE_EXTRA_SOURCES_DIR) and
cve_agent.backend (CVE_EXTRA_BACKENDS_DIR) to load third-party .py files
dropped into a plugin directory, with the same filesystem trust checks in
both places: only the project's own extra/ directory (or an explicitly
configured path) is loaded, and only from a directory owned by the current
user and not world-writable. Per-file checks are opt-in (``strict_files``):
the extractor deliberately allows symlinked source plugins, the agent
backend loader does not.
"""
import importlib.util
import logging
import os
from collections.abc import Callable
from pathlib import Path


def load_plugins(directory: Path, module_prefix: str, *,
                 log_failure: Callable[[str, Exception], None] | None = None,
                 strict_files: bool = False) -> None:
    """Discover and exec every ``*.py`` file in ``directory``.

    Args:
        directory: Plugin directory to scan. Silently skipped if it does
            not exist.
        module_prefix: Prefix for the synthetic module name each plugin is
            loaded under (e.g. ``"extra."``); the file's stem is appended.
        log_failure: Called with ``(filename, exception)`` when a plugin
            raises while loading. If omitted, load failures are silent.
        strict_files: Also reject plugin files that are symlinks,
            world-writable, or not owned by the current user.

    Security:
        Refuses to load from a plugin directory that is world-writable or
        not owned by the current user, and skips files starting with ``_``.
    """
    extra_path = Path(directory).resolve()
    if not extra_path.is_dir():
        return
    dir_stat = extra_path.stat()
    if dir_stat.st_mode & 0o002:
        logging.warning(
            "Plugin directory %s is world-writable, skipping plugin loading",
            extra_path)
        return
    if dir_stat.st_uid != os.getuid():
        logging.warning(
            "Plugin directory %s not owned by current user, skipping",
            extra_path)
        return
    for py_file in sorted(extra_path.glob('*.py')):
        if py_file.name.startswith('_'):
            continue
        if strict_files and not _file_trusted(py_file):
            continue
        try:
            spec = importlib.util.spec_from_file_location(
                f"{module_prefix}{py_file.stem}", py_file)
            if spec is None or spec.loader is None:
                continue
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)  # type: ignore[union-attr]
        except Exception as e:  # pylint: disable=broad-except
            if log_failure is not None:
                log_failure(py_file.name, e)


def _file_trusted(py_file: Path) -> bool:
    """Return whether one plugin file passes the strict per-file checks."""
    if py_file.is_symlink():
        logging.warning("Plugin %s is a symlink, skipping", py_file.name)
        return False
    try:
        file_stat = py_file.stat()
    except OSError:
        logging.debug("Cannot stat %s, skipping", py_file.name)
        return False
    if file_stat.st_mode & 0o002:
        logging.warning("Plugin %s is world-writable, skipping", py_file.name)
        return False
    if file_stat.st_uid != os.getuid():
        logging.warning("Plugin %s not owned by current user, skipping",
                        py_file.name)
        return False
    return True

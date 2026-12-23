# Copyright (C) 2026 Ericsson AB
# SPDX-License-Identifier: MIT
"""Git helpers, upstream SHA resolution, and file-scope enforcement.

Provides git command wrappers, upstream SHA lookup from CVE metadata /
cve_corrector state, the three-layer scope guard (pre-commit hook,
post-session revert of unauthorized changes), and the commit-msg hook that
enforces the backport-note length budget.
"""
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

from shared import build_git_env
from shared.git_runner import (
    force_checkout_branch,
    has_in_progress_operation,  # noqa: F401  (re-exported for the backends)
    merge_diff_flags,
    run_capture,  # noqa: F401
    run_git_display,  # noqa: F401
    run_git_stdout,  # noqa: F401
)

from . import get_build_dir
from .commit_notes import EXIT_NOTES_REJECTED


def get_upstream_sha(cve_info: dict, workspace_path: Path) -> str:
    """Get the primary upstream SHA from CVE info or workspace state.

    For display/logging purposes. Use get_all_upstream_shas() for
    computing the full set of allowed files.

    Args:
        cve_info: CVE metadata dict.
        workspace_path: Path to workspace.

    Returns:
        Upstream SHA string, or "unknown" if not found.
    """
    state = _load_corrector_state(workspace_path)
    if state:
        return state.get('commit_hash', 'unknown')

    hashes = cve_info.get('hashes', [])
    return hashes[0] if hashes else "unknown"


def get_all_upstream_shas(cve_info: dict, workspace_path: Path) -> list[str]:
    """Get all upstream SHAs whose files are in scope for this CVE fix.

    For a PR series, returns all commits in the series. For single
    commits, returns the one that was applied.

    Args:
        cve_info: CVE metadata dict.
        workspace_path: Path to workspace.

    Returns:
        List of SHA strings. May be empty if nothing found.
    """
    state = _load_corrector_state(workspace_path)

    if state and state.get('series_state'):
        commits = state['series_state'].get('commits', [])
        if commits:
            return commits

    if state and state.get('commit_hash'):
        return [state['commit_hash']]

    hashes = cve_info.get('hashes', [])
    return [hashes[0]] if hashes else []


def has_unmerged_paths(workspace_path: Path) -> bool:
    """Check whether `git status --porcelain` reports any unmerged path.

    Shared by both AI backends' post-session resolution check. Conservatively
    reports an unmerged path (``True``) if the status query itself fails,
    since callers gating on "fully resolved" cannot otherwise tell "no
    conflicts" apart from "git could not be queried".

    Args:
        workspace_path: Path to workspace.

    Returns:
        True if any status line has a ``U`` in either status column, or the
        status query failed.
    """
    result = run_capture(['git', 'status', '--porcelain'], cwd=workspace_path)
    if result.returncode != 0:
        return True
    return any(
        line and len(line) >= 2 and (line[0] == 'U' or line[1] == 'U')
        for line in result.stdout.splitlines()
    )


def check_resolution(workspace_path: Path) -> bool:
    """Check whether a session's conflict/merge is fully resolved.

    Shared by both AI backends' post-session verification: a cherry-pick or
    merge that is still in progress (staged but never ``--continue``d) must
    not be mistaken for a genuinely finished one, even though staging a
    conflicted file clears its ``U`` marker from porcelain output.

    Args:
        workspace_path: Path to workspace.

    Returns:
        True if resolved: no in-progress operation and no unmerged paths.
    """
    if has_in_progress_operation(workspace_path):
        return False
    return not has_unmerged_paths(workspace_path)


def get_changed_files(git_args: list[str], cwd: Path) -> set[str]:
    """Run a git command and return the output lines as a set.

    Args:
        git_args: Git arguments to run.
        cwd: Working directory.

    Returns:
        Set of non-empty output lines.
    """
    output = run_git_stdout(git_args, cwd)
    return set(line for line in output.splitlines() if line)


def upstream_changed_files(workspace_path: Path, sha: str) -> set[str]:
    """Return the files an upstream commit touches, merge commits included.

    Args:
        workspace_path: Path to workspace.
        sha: Upstream commit hash.

    Returns:
        Set of repo-relative paths; empty when the commit is unknown locally.
    """
    flags = merge_diff_flags(workspace_path, sha)
    return get_changed_files(
        ['show', *flags, '--name-only', '--format=', sha], workspace_path)


_COMMON_PREFIXES = ('src/', 'lib/', 'source/')

# Directories never worth scanning when hunting for a moved file's new home.
_MOVED_FILE_SKIP_DIRS = frozenset({
    '.git', 'build', 'dist', '__pycache__', 'node_modules', '.pc',
})

# Upper bound on tree entries examined while resolving a moved path. A CVE fix
# touches a handful of files; walking a huge tree repeatedly would cost more
# than the lookup is worth.
_MOVED_FILE_SCAN_LIMIT = 20000


def _find_moved_file(filename: str, workspace_path: Path) -> str | None:
    """Locate a uniquely-named file that upstream keeps at a different path.

    Stable branches and upstream master often disagree on layout. libsoup is
    the case that motivated this: 3.x keeps websocket sources in
    ``libsoup/websocket/``, while the 2.4 branch (the ``libsoup-2.4`` recipe)
    keeps them flat in ``libsoup/``. An allowed-files list derived from a 3.x
    commit therefore names a path that does not exist in the tree being
    patched, leaving the agent unable to edit the very file it must fix -- in
    bench_20260831_140123 that cost four of five models an escalation on
    CVE-2024-52532, one of them trying to `mkdir` the upstream directory.

    Only an **unambiguous** match counts: if the basename occurs more than once
    in the tree (``Makefile``, ``meson.build``, ...) there is no way to tell
    which is meant, and widening scope to the wrong file is worse than leaving
    it out.

    Args:
        filename: Basename to search for.
        workspace_path: Root of the tree to search.

    Returns:
        The single matching path relative to ``workspace_path``, or ``None``
        when there is no match or more than one.
    """
    matches: list[str] = []
    scanned = 0
    for root, dirs, files in os.walk(workspace_path):
        dirs[:] = [d for d in dirs if d not in _MOVED_FILE_SKIP_DIRS]
        scanned += len(files)
        if scanned > _MOVED_FILE_SCAN_LIMIT:
            return None
        if filename in files:
            matches.append(
                str((Path(root) / filename).relative_to(workspace_path)))
            if len(matches) > 1:
                return None
    return matches[0] if len(matches) == 1 else None


def expand_path_variants(allowed: set[str], workspace_path: Path) -> set[str]:
    """Expand allowed paths to include variants with/without common prefixes.

    If upstream uses src/foo.c but workspace has foo.c (or vice versa),
    include both so the scope guard doesn't reject the agent's work.
    Also handles monorepo subprojects/ prefixes (e.g. gstreamer), and files
    the stable branch keeps at a different path than upstream master.

    Args:
        allowed: Paths taken from the upstream commit(s).
        workspace_path: Path to workspace, used to test which variants exist.

    Returns:
        The input set plus every existing path variant.
    """
    expanded = set(allowed)
    for filepath in list(allowed):
        # Handle subprojects/<name>/ prefix (monorepo pattern)
        parts = filepath.split('/')
        if len(parts) > 2 and parts[0] == 'subprojects':
            # Strip subprojects/<name>/ prefix
            stripped = '/'.join(parts[2:])
            if (workspace_path / stripped).exists():
                expanded.add(stripped)

        for prefix in _COMMON_PREFIXES:
            if filepath.startswith(prefix):
                stripped = filepath[len(prefix):]
                if (workspace_path / stripped).exists():
                    expanded.add(stripped)
            else:
                prefixed = prefix + filepath
                if (workspace_path / prefixed).exists():
                    expanded.add(prefixed)

        # Last resort: upstream's path is absent here and no prefix rule found
        # it, so the file may simply live elsewhere on this branch. Only accept
        # a unique basename match.
        if not (workspace_path / filepath).exists():
            moved = _find_moved_file(Path(filepath).name, workspace_path)
            if moved:
                expanded.add(moved)
    return expanded


def compute_allowed_files(cve_info: dict, workspace_path: Path) -> set[str]:
    """Compute the file-scope boundary for an AI session.

    Single source of truth for both the scope guard
    (:func:`install_scope_hook`) and the ``Allowed Files`` section of
    ``context.md``, so the two can never disagree.

    Derived from every upstream SHA in scope; when none of them resolve in the
    workspace, falls back to what the corrector actually changed
    (``original-version..HEAD``) plus any unmerged paths.

    Args:
        cve_info: CVE metadata dict.
        workspace_path: Path to workspace.

    Returns:
        Set of files the agent may modify and stage. Empty means the scope
        could not be determined — callers must not start a session, since the
        guard would reject every write.
    """
    allowed: set[str] = set()
    for sha in get_all_upstream_shas(cve_info, workspace_path):
        allowed |= upstream_changed_files(workspace_path, sha)

    if not allowed:
        allowed |= get_changed_files(
            ['diff', '--name-only', 'original-version..HEAD'], workspace_path)
        allowed |= get_changed_files(
            ['diff', '--name-only', '--diff-filter=U'], workspace_path)

    return expand_path_variants(allowed, workspace_path)


# --- File-scope enforcement ---

#: Marker line every auto-installed hook carries, so a re-install can tell its
#: own leftover hook from a user's real one and never back up (or delete) the
#: wrong file.
_HOOK_MARKER = '# CVE Agent auto-installed hook'


def _backup_existing_hook(hook_path: Path, backup_path: Path) -> None:
    """Move a user's hook aside, ignoring one we installed ourselves.

    Installing twice without an intervening removal (a crashed session, or two
    installs in a row) would otherwise back up our own hook over the user's
    real backup and then restore ours as if it were theirs.

    Args:
        hook_path: Hook we are about to write.
        backup_path: Where a pre-existing hook is preserved.
    """
    if not hook_path.exists():
        return
    try:
        # errors='replace' keeps a non-UTF-8 hook (any script is possible here)
        # from raising: a decode failure must not abort the session, and must
        # not skip the backup either.
        existing = hook_path.read_text(encoding='utf-8', errors='replace')
    except OSError:
        existing = ''
    if _HOOK_MARKER in existing:
        hook_path.unlink()
        return
    hook_path.rename(backup_path)


def warn_if_hooks_disabled(workspace_path: Path) -> bool:
    """Warn when git config makes the auto-installed hooks inert.

    ``core.hooksPath`` redirects git to a different hook directory, which
    silently disables both the file-scope guard and the commit-note budget —
    the guards would appear installed while never running.

    Args:
        workspace_path: Path to workspace.

    Returns:
        ``True`` when hooks are active, ``False`` when they are bypassed.
    """
    hooks_path = run_git_stdout(
        ['config', '--get', 'core.hooksPath'], workspace_path).strip()
    if not hooks_path:
        return True
    print(f"\n\u26a0 git core.hooksPath is set to {hooks_path!r} — the CVE "
          f"agent's pre-commit scope guard and commit-msg note budget are "
          f"NOT active in this workspace.")
    return False


def _hook_paths(workspace_path: Path, name: str) -> tuple[Path, Path, Path]:
    """Return ``(hooks_dir, hook_path, backup_path)`` for a named git hook."""
    hooks_dir = workspace_path / '.git' / 'hooks'
    return hooks_dir, hooks_dir / name, hooks_dir / f'{name}.bak'


def _remove_hook(hook_path: Path, backup_path: Path, *extra: Path) -> None:
    """Remove an installed hook (and any extra data files it wrote), restoring the backup."""
    if hook_path.exists():
        hook_path.unlink()
    for path in extra:
        if path.exists():
            path.unlink()
    if backup_path.exists():
        backup_path.rename(hook_path)


def install_scope_hook(workspace_path: Path, allowed: set[str]) -> None:
    """Install a git pre-commit hook that rejects unauthorized files.

    Backs up any existing hook and writes a script that checks staged files
    against the allowed set.

    Args:
        workspace_path: Path to workspace.
        allowed: Set of file paths allowed to be committed.
    """
    hooks_dir, hook_path, backup_path = _hook_paths(workspace_path, 'pre-commit')
    hooks_dir.mkdir(parents=True, exist_ok=True)

    _backup_existing_hook(hook_path, backup_path)

    # Write allowed files to a separate data file (avoids heredoc injection
    # and handles filenames with special characters safely).
    allowed_file = hooks_dir / 'cve-agent-allowed-files'
    allowed_file.write_text('\n'.join(sorted(allowed)), encoding='utf-8')

    hook_path.write_text(
        '#!/bin/bash\n'
        f'{_HOOK_MARKER}\n'
        '# CVE Agent scope guard — auto-installed, auto-removed\n'
        f'ALLOWED_FILE="{allowed_file}"\n'
        'while IFS= read -r f; do\n'
        '  if ! grep -qxF "$f" "$ALLOWED_FILE"; then\n'
        '    echo "BLOCKED by CVE agent: $f is not in the upstream commit" >&2\n'
        '    echo "Unstage it with: git restore --staged $f" >&2\n'
        '    exit 1\n'
        '  fi\n'
        'done < <(git diff --cached --name-only)\n',
        encoding='utf-8',
    )
    hook_path.chmod(0o755)


def remove_scope_hook(workspace_path: Path) -> None:
    """Remove the scope guard pre-commit hook, restoring any backup.

    Args:
        workspace_path: Path to workspace.
    """
    hooks_dir, hook_path, backup_path = _hook_paths(workspace_path, 'pre-commit')
    _remove_hook(hook_path, backup_path, hooks_dir / 'cve-agent-allowed-files')


# --- Commit-note budget enforcement ---

def install_notes_hook(workspace_path: Path) -> None:
    """Install a git commit-msg hook that rejects over-long backport notes.

    The hook delegates to :mod:`cve_agent.commit_notes`, which owns the budget
    rules, so the AI's own ``git cherry-pick --continue`` / ``git commit
    --amend`` fails while the cherry-pick is still in progress and
    ``.git/MERGE_MSG`` is preserved — the AI can shorten the notes and retry
    without losing work.

    The interpreter and package root are resolved at install time (the
    workspace is a different repository with no relation to this package's
    location) and shell-quoted, so a path with spaces cannot break the hook.

    The hook **fails open**: only the checker's dedicated rejection status
    (:data:`cve_agent.commit_notes.EXIT_NOTES_REJECTED`) rejects the commit. A
    broken environment — interpreter gone, package not importable — warns and
    lets the commit through, because a check that cannot run must not deadlock
    a session that is told never to bypass the hook.

    Backs up any existing hook, mirroring :func:`install_scope_hook`.

    Args:
        workspace_path: Path to workspace.
    """
    hooks_dir, hook_path, backup_path = _hook_paths(workspace_path, 'commit-msg')
    hooks_dir.mkdir(parents=True, exist_ok=True)

    _backup_existing_hook(hook_path, backup_path)

    package_root = shlex.quote(str(Path(__file__).resolve().parent.parent))
    interpreter = shlex.quote(sys.executable)

    hook_path.write_text(
        '#!/bin/bash\n'
        f'{_HOOK_MARKER}\n'
        '# CVE Agent commit-note budget guard — auto-installed, auto-removed\n'
        f'PYTHONPATH={package_root}${{PYTHONPATH:+:$PYTHONPATH}} \\\n'
        f'  {interpreter} -m cve_agent.commit_notes "$1"\n'
        'rc=$?\n'
        f'if [ "$rc" -eq {EXIT_NOTES_REJECTED} ]; then\n'
        '  exit 1\n'
        'fi\n'
        'if [ "$rc" -ne 0 ]; then\n'
        '  echo "cve-agent note check could not run (rc=$rc) — '
        'allowing commit" >&2\n'
        'fi\n'
        'exit 0\n',
        encoding='utf-8',
    )
    hook_path.chmod(0o755)


def remove_notes_hook(workspace_path: Path) -> None:
    """Remove the commit-note budget hook, restoring any backup.

    Args:
        workspace_path: Path to workspace.
    """
    hooks_dir, hook_path, backup_path = _hook_paths(workspace_path, 'commit-msg')
    _remove_hook(hook_path, backup_path)


def revert_unauthorized_changes(workspace_path: Path,
                                allowed: set[str],
                                sequence_paths: set[str] | None = None,
                                previously_committed: set[str] | None = None) -> None:
    """Revert committed changes to unauthorized files.

    Working-tree changes are left alone (they are ephemeral and get
    cleaned by git_clean_workspace before devtool transfer).  Only
    committed unauthorized files are removed from the commit.

    Args:
        workspace_path: Path to workspace.
        allowed: Set of file paths allowed by the upstream commit.
        sequence_paths: Paths the corrector authorized for the commits Git's
            sequencer creates for the rest of a fix series. They are part of the
            selected operation even though the model may not write them, so
            stripping them here would silently mutilate an applied series.
        previously_committed: Paths already committed between
            ``original-version`` and the start of *this* attempt (i.e. work
            landed and authorized by an earlier attempt in the same conflict
            series). ``allowed`` narrows to each attempt's own conflicted
            commit, so without this a later no-progress retry would see an
            earlier attempt's already-committed file as unauthorized and
            squash it back out, silently discarding validated prior work.
    """

    # Revert unauthorized committed changes.
    # Use soft reset to squash all commits since original-version, then
    # selectively re-commit only allowed files. This handles multiple
    # commits and --no-verify bypasses.
    # Guard: if agent switched to devtool branch, force back to CVE branch
    # before checking committed changes.
    current_branch = run_git_stdout(['rev-parse', '--abbrev-ref', 'HEAD'], workspace_path).strip()
    if current_branch == 'devtool':
        # Find the CVE branch (any branch that isn't devtool/main/master)
        branches = run_git_stdout(['branch', '--list'], workspace_path).splitlines()
        cve_branch = None
        for b in branches:
            name = b.strip().lstrip('* ')
            if name and name not in ('devtool', 'main', 'master', 'devtool-base'):
                cve_branch = name
                break
        if cve_branch:
            print(f"\n⚠ Agent switched to devtool branch — forcing back to {cve_branch}")
            if not force_checkout_branch(workspace_path, cve_branch):
                print(f"⚠ Failed to check out {cve_branch} — "
                      "skipping unauthorized-change revert")
                return
        else:
            return
    committed = set(run_git_stdout(
        ['diff', '--name-only', 'original-version..HEAD'], workspace_path
    ).splitlines())
    commit_unauthorized = (
        committed - allowed - (sequence_paths or set()) - (previously_committed or set()))

    if not commit_unauthorized:
        return

    print(f"\n⚠ Removing {len(commit_unauthorized)} unauthorized file(s) from commit:")
    for filepath in sorted(commit_unauthorized):
        print(f"  - {filepath}")

    # Preserve the message of the *earliest* commit being squashed: it is the
    # one the fix is attributed to. Using HEAD's message would relabel a series
    # with its last follow-up commit's subject.
    revisions = run_git_stdout(
        ['rev-list', 'original-version..HEAD'], workspace_path).split()
    oldest = revisions[-1] if revisions else 'HEAD'
    msg = run_git_stdout(['log', '-1', '--format=%B', oldest], workspace_path)
    saved_head_result = run_capture(
        ['git', 'rev-parse', 'HEAD'], cwd=workspace_path
    )
    saved_head = saved_head_result.stdout.strip() if saved_head_result.returncode == 0 else None
    result = subprocess.run(
        ['git', 'reset', '--soft', 'original-version'],
        cwd=workspace_path, env=build_git_env(), check=False
    )
    if result.returncode != 0:
        print("⚠ Failed to reset to original-version — leaving branch unchanged")
        return

    # Unstage unauthorized files and restore/remove them
    for filepath in commit_unauthorized:
        subprocess.run(
            ['git', 'reset', 'HEAD', '--', filepath],
            cwd=workspace_path, env=build_git_env(), capture_output=True, check=False
        )
        exists_at_base = subprocess.run(
            ['git', 'cat-file', '-e', f'original-version:{filepath}'],
            cwd=workspace_path, env=build_git_env(), capture_output=True, check=False
        ).returncode == 0
        if exists_at_base:
            subprocess.run(
                ['git', 'checkout', 'original-version', '--', filepath],
                cwd=workspace_path, env=build_git_env(), check=False
            )
        else:
            full_path = workspace_path / filepath
            if full_path.exists():
                full_path.unlink()

    # Re-commit with only allowed changes
    commit_result = subprocess.run(
        ['git', 'commit', '-m', msg],
        cwd=workspace_path, env=build_git_env(), check=False
    )
    if commit_result.returncode != 0:
        print(f"⚠ Re-commit failed — restoring branch to {(saved_head or 'HEAD')[:12]}")
        if saved_head:
            subprocess.run(
                ['git', 'reset', '--soft', saved_head],
                cwd=workspace_path, env=build_git_env(), check=False
            )


# --- Internal helpers ---

def _load_corrector_state(workspace_path: Path) -> dict | None:
    """Load the cve_corrector state file for this workspace.

    Args:
        workspace_path: Path to workspace.

    Returns:
        State dict, or None if not found.
    """
    recipe = workspace_path.name
    build_dir = get_build_dir(workspace_path)
    state_file = build_dir / 'workspace' / 'cve_corrector' / f'{recipe}.json'
    if state_file.exists():
        try:
            return json.loads(state_file.read_text(encoding='utf-8'))
        except (json.JSONDecodeError, OSError):
            pass
    return None

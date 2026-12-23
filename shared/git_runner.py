# Copyright (C) 2026 Ericsson AB
# SPDX-License-Identifier: MIT
"""Consolidated git/subprocess runner used by cve_corrector and cve_agent.

Provides two levels of abstraction:
- run_capture(): low-level, returns CompletedProcess (for corrector)
- run_git_stdout(): high-level git-only, returns stdout str (for agent)
"""
import io
import logging
import os
import subprocess
import tarfile
from pathlib import Path, PurePosixPath

from shared import TEXT_ENCODING, TEXT_ERRORS, build_git_env

logger = logging.getLogger(__name__)

# Batch size for chunking file lists into `git checkout`/`git reset`
# invocations. Keeps argv comfortably under typical platform ARG_MAX limits
# even for long absolute-ish repo-relative paths, while still collapsing
# hundreds of per-file subprocess spawns into a handful of calls.
_CHECKOUT_BATCH_SIZE = 200


def _chunked(items: list[str], size: int) -> list[list[str]]:
    """Split ``items`` into consecutive chunks of at most ``size`` entries."""
    return [items[i:i + size] for i in range(0, len(items), size)]


def is_git_cmd(cmd: list[str]) -> bool:
    """Check if a command is a git command that needs the restricted env."""
    return bool(cmd) and str(cmd[0]) == 'git'


def run_capture(cmd: list[str],
                cwd: Path | None = None) -> subprocess.CompletedProcess:
    """Execute command and capture output.

    Automatically injects the restricted git environment for git commands.

    Args:
        cmd: Command and arguments to execute.
        cwd: Working directory for the command.

    Returns:
        CompletedProcess with stdout/stderr as strings (undecodable bytes
        replaced, see shared.TEXT_ERRORS).
    """
    env = build_git_env() if is_git_cmd(cmd) else None
    return subprocess.run(cmd, cwd=cwd, capture_output=True,
                          encoding=TEXT_ENCODING, errors=TEXT_ERRORS,
                          check=False, env=env)


def resolve_git_identity() -> tuple[str, str] | None:
    """Resolve the operator's global git identity, if fully configured.

    Reads ``user.name``/``user.email`` from the *global* git config only
    (``git config --global``) — this never touches per-repository config
    and never mutates process state. Callers decide whether/how to use the
    result (e.g. seeding ``GIT_AUTHOR_NAME``/``GIT_AUTHOR_EMAIL`` env vars).

    Returns:
        ``(name, email)`` if both are configured and non-empty, else
        ``None``.
    """
    name_result = run_capture(['git', 'config', '--global', 'user.name'])
    name = name_result.stdout.strip() if name_result.returncode == 0 else ''
    if not name:
        return None
    email_result = run_capture(['git', 'config', '--global', 'user.email'])
    email = email_result.stdout.strip() if email_result.returncode == 0 else ''
    if not email:
        return None
    return name, email


def run_git_stdout(args: list[str], cwd: Path) -> str:
    """Run git command and return stdout, or empty string on failure.

    Args:
        args: Git arguments (without 'git' prefix).
        cwd: Working directory.

    Returns:
        Stripped stdout on success, empty string on failure or missing cwd.
    """
    if not cwd.exists():
        return ""
    result = subprocess.run(
        ['git'] + args, cwd=cwd, env=build_git_env(),
        capture_output=True, encoding=TEXT_ENCODING, errors=TEXT_ERRORS,
        check=False
    )
    return result.stdout.strip() if result.returncode == 0 else ""


def is_merge_commit(cwd: Path, commit: str) -> bool:
    """Check whether *commit* is a merge (has more than one parent).

    Args:
        cwd: Repository working directory.
        commit: Commit-ish to inspect.

    Returns:
        True if the commit resolves and has 2+ parents, False otherwise
        (including when the object is missing).
    """
    # "<commit> <parent1> [<parent2> ...]" — 3+ fields means a merge.
    out = run_git_stdout(['rev-list', '--parents', '-n', '1', commit], cwd)
    return len(out.split()) > 2


def has_in_progress_operation(workspace_path: Path) -> bool:
    """Check whether a cherry-pick or merge is still mid-flight.

    Staging a conflicted file (`git add`) clears its U marker in `git status
    --porcelain` output, but the operation itself isn't finalized until
    `--continue` commits it. Callers must therefore treat this as unresolved
    even when porcelain shows nothing outstanding, or a session that staged
    but never continued looks identical to a genuinely finished one.

    Args:
        workspace_path: Path to workspace.

    Returns:
        True if CHERRY_PICK_HEAD or MERGE_HEAD is present under .git.
    """
    git_dir = workspace_path / '.git'
    return (git_dir / 'CHERRY_PICK_HEAD').exists() or (git_dir / 'MERGE_HEAD').exists()


def merge_diff_flags(cwd: Path, commit: str) -> list[str]:
    """Return the ``git show``/``diff-tree`` flags needed to see *commit*'s diff.

    ``git show`` deliberately prints **no diff** for a merge commit: the default
    combined-diff format suppresses hunks that came verbatim from a parent, so a
    clean GitHub "Merge pull request" commit shows an empty diff and an empty
    ``--name-only`` file list. Many upstream CVE fixes are referenced by exactly
    such merge SHAs, and treating their file list as empty silently drops the
    whole fix from any scope computed from it.

    ``-m --first-parent`` asks git for the diff against the first parent (the
    branch being merged into), which is the change the merge actually
    introduced. Both flags are harmless on non-merge commits, but they are only
    added when needed so ordinary commits keep their exact previous output.

    Args:
        cwd: Repository working directory.
        commit: Commit-ish that will be passed to ``git show``/``diff-tree``.

    Returns:
        ``['-m', '--first-parent']`` for a merge commit, else an empty list.
    """
    return ['-m', '--first-parent'] if is_merge_commit(cwd, commit) else []


def force_checkout_branch(cwd: Path, branch: str) -> bool:
    """Check out a branch, escalating cleanup until the switch succeeds.

    A devtool workspace tree is routinely left dirty: builds regenerate
    tracked autotools output (``configure``, ``Makefile.in``, ``aclocal.m4``,
    ``config/*``) and submodule content, and an aborted AI session can leave
    unmerged index entries behind.  A plain ``git checkout`` then fails with
    "Your local changes would be overwritten by checkout", stranding the tree
    on the wrong branch.

    Escalation order — each step only runs if the previous checkout failed,
    so no more state is discarded than necessary:

    1. plain ``checkout``
    2. ``checkout -f`` (discard tracked modifications and unmerged entries)
    3. ``reset --hard`` + submodule ``reset --hard`` then ``checkout -f``
    4. ``clean -fd`` (keeping ``oe-local-files``) then ``checkout -f``

    On success after any forced step, submodule working trees are re-synced to
    the target branch's gitlinks so the tree is coherent for the next
    cherry-pick.  A plain (non-forced) checkout leaves submodules untouched.

    Args:
        cwd: Repository working directory.
        branch: Branch name to check out.

    Returns:
        True if the repo ends up on ``branch``, False otherwise.
    """
    def _checkout(*flags: str) -> bool:
        if run_capture(['git', 'checkout', *flags, branch],
                       cwd=cwd).returncode != 0:
            return False
        # A forced switch leaves submodule working trees at the previous
        # branch's commits, which shows up as a dirty tree and blocks the
        # next cherry-pick.
        if flags and (cwd / '.gitmodules').exists():
            run_capture(['git', 'submodule', 'update', '--init',
                         '--recursive', '--force'], cwd=cwd)
        return True

    if _checkout():
        return True
    if _checkout('-f'):
        return True

    run_capture(['git', 'reset', '--hard', 'HEAD'], cwd=cwd)
    run_capture(['git', 'submodule', 'foreach', '--recursive',
                 'git', 'reset', '--hard'], cwd=cwd)
    if _checkout('-f'):
        return True

    # Last resort: untracked files (e.g. copied from the devtool branch) are
    # shadowing tracked paths on the target branch.  They are regenerated by
    # copy_missing_files_from_devtool() before the next build.
    run_capture(['git', 'clean', '-fd', '-e', 'oe-local-files'], cwd=cwd)
    run_capture(['git', 'submodule', 'foreach', '--recursive',
                 'git', 'clean', '-fd'], cwd=cwd)
    return _checkout('-f')


def run_git_display(args: list[str], cwd: Path) -> None:
    """Run git command with output printed directly (no pager).

    Args:
        args: Git arguments (without 'git' prefix).
        cwd: Working directory.
    """
    subprocess.run(
        ['git', '--no-pager'] + args, cwd=cwd, env=build_git_env(),
        check=False
    )


def _get_submodule_paths(workspace_path: Path) -> set[str]:
    """Return registered submodule paths from .gitmodules, if any."""
    gitmodules = workspace_path / '.gitmodules'
    if not gitmodules.exists():
        return set()
    paths: set[str] = set()
    for line in gitmodules.read_text().splitlines():
        stripped = line.strip()
        if stripped.startswith('path'):
            # e.g. "path = modules/oniguruma"
            _, _, value = stripped.partition('=')
            if value.strip():
                paths.add(value.strip())
    return paths


def _is_own_repository(directory: Path) -> bool:
    """Whether *directory* is itself the top level of a git repository.

    A submodule that was initialised has its own ``.git``. One whose update
    failed is an empty directory inside the superproject, where git resolves
    to the superproject's top level instead.
    """
    if not directory.is_dir():
        return False
    result = run_capture(['git', 'rev-parse', '--show-toplevel'], cwd=directory)
    if result.returncode != 0 or not result.stdout.strip():
        return False
    return Path(result.stdout.strip()).resolve() == directory.resolve()


def _exclude_pattern(relative_path: str) -> str:
    """Anchored gitignore pattern matching exactly *relative_path*."""
    escaped = ''.join('\\' + c if c in '*?[]\\' else c for c in relative_path)
    if escaped[:1] in ('#', '!'):
        escaped = '\\' + escaped
    return '/' + escaped


def _exclude_from_status(repository: Path, relative_paths: list[str]) -> None:
    """Add *relative_paths* to the repository's local ``info/exclude``.

    Copied files are untracked content of the submodule; without this the
    superproject reports the submodule as modified. The exclude file is local
    to the clone, so no tracked content changes.
    """
    result = run_capture(['git', 'rev-parse', '--git-path', 'info/exclude'],
                         cwd=repository)
    if result.returncode != 0 or not result.stdout.strip():
        logger.warning("Cannot locate info/exclude of %s", repository)
        return
    exclude = Path(result.stdout.strip())
    if not exclude.is_absolute():
        exclude = repository / exclude
    existing = (exclude.read_text(encoding='utf-8', errors='replace').splitlines()
                if exclude.exists() else [])
    wanted = [_exclude_pattern(p) for p in relative_paths]
    new = [pattern for pattern in dict.fromkeys(wanted) if pattern not in existing]
    if not new:
        return
    exclude.parent.mkdir(parents=True, exist_ok=True)
    with exclude.open('a', encoding='utf-8') as handle:
        if existing and not exclude.read_text(encoding='utf-8',
                                              errors='replace').endswith('\n'):
            handle.write('\n')
        handle.write('\n'.join(new) + '\n')


def _stays_within(directory: Path, root: Path) -> bool:
    """Whether *directory* (which may not exist yet) resolves inside *root*.

    The nearest existing ancestor is resolved, so a symlinked parent that
    points elsewhere is detected before any directory is created through it.
    """
    probe = directory
    while not os.path.lexists(probe):
        if probe.parent == probe:
            return False
        probe = probe.parent
    resolved = probe.resolve()
    return resolved == root or root in resolved.parents


def _extract_regular_files(workspace_path: Path, tree: str, paths: list[str],
                           confine_to: Path) -> list[str]:
    """Write *paths* of *tree* into the working tree; return those written.

    Only regular files are written and none is overwritten. A path whose
    parents resolve outside *confine_to* (through a symlink) is skipped, as
    are symlinks themselves, so a hostile archive cannot write elsewhere.
    """
    written: list[str] = []
    wanted = set(paths)
    root = confine_to.resolve()
    for chunk in _chunked(paths, _CHECKOUT_BATCH_SIZE):
        archive = subprocess.run(
            # Literal pathspecs: names like ``gen[1].h`` must not also select
            # their glob matches; the ``wanted`` check below is the safety net.
            ['git', '--literal-pathspecs', 'archive', '--format=tar', tree, '--', *chunk],
            cwd=workspace_path, capture_output=True, check=False,
            env=build_git_env())
        if archive.returncode != 0:
            logger.warning("git archive failed: %s",
                           archive.stderr.decode(TEXT_ENCODING, TEXT_ERRORS).strip())
            continue
        try:
            with tarfile.open(fileobj=io.BytesIO(archive.stdout)) as tar:
                for member in tar:
                    name = member.name
                    if (not member.isreg() or name not in wanted
                            or PurePosixPath(name).is_absolute()
                            or '..' in PurePosixPath(name).parts):
                        continue
                    destination = workspace_path / name
                    if os.path.lexists(destination):
                        continue
                    if not _stays_within(destination.parent, root):
                        logger.warning("Skipping %s: resolves outside %s", name, root)
                        continue
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    source = tar.extractfile(member)
                    if source is None:
                        continue
                    try:
                        with destination.open('xb') as handle:
                            handle.write(source.read())
                    except OSError as error:
                        logger.warning("Cannot write %s: %s", name, error)
                        continue
                    destination.chmod(0o755 if member.mode & 0o111 else 0o644)
                    written.append(name)
        except tarfile.TarError as error:
            logger.warning("Cannot read archive of %s: %s", tree, error)
    return written


def copy_missing_submodule_files_from_devtool(workspace_path: Path) -> None:
    """Copy tarball-only files into checked-out submodules.

    Release tarballs of recipes that vendor a submodule (python3-aiohttp's
    ``vendor/llhttp``) ship generated output inside it, e.g.
    ``vendor/llhttp/build/llhttp.h``, which the submodule's own history never
    contains. Once the submodule is populated from its pinned commit those
    files are gone and the build fails on the missing header.

    :func:`copy_missing_files_from_devtool` skips submodule paths because the
    superproject must not track regular files under a gitlink. These files
    are therefore written *inside* the submodule checkout, never overwrite
    anything, and are added to the submodule's local ``info/exclude`` so that
    git status stays clean. A submodule that is not an initialised repository
    is left alone: files written under an empty gitlink directory would
    become untracked content of the superproject.

    Nested submodules are not handled.
    """
    for submodule in sorted(_get_submodule_paths(workspace_path)):
        directory = workspace_path / submodule
        if not _is_own_repository(directory):
            continue
        prefix = submodule.rstrip('/') + '/'
        listed = run_capture(
            ['git', 'ls-tree', '-r', '-z', '--name-only', 'devtool', '--', prefix],
            cwd=workspace_path)
        tracked = run_capture(
            ['git', 'ls-tree', '-r', '-z', '--name-only', 'HEAD'], cwd=directory)
        if listed.returncode != 0 or tracked.returncode != 0:
            continue
        tracked_set = set(tracked.stdout.split('\0'))
        missing = [path for path in listed.stdout.split('\0')
                   if path.startswith(prefix) and path[len(prefix):] not in tracked_set
                   and not os.path.lexists(workspace_path / path)]
        if not missing:
            continue
        written = _extract_regular_files(workspace_path, 'devtool', missing, directory)
        if not written:
            continue
        logger.info("Copied %s tarball-only file(s) into submodule %s",
                    len(written), submodule)
        _exclude_from_status(directory, [path[len(prefix):] for path in written])


# A submodule can itself have submodules (gnutls' devel/libtasn1 carries
# gnulib); git is not expected to nest anywhere near this deep.
_MAX_SUBMODULE_DEPTH = 8


def reset_submodule_worktrees(workspace_path: Path, _depth: int = 0) -> None:
    """Restore tracked content of initialised submodules to the recorded commit.

    A build can rewrite tracked files inside a submodule (a bootstrap step
    patching gnulib, say), which git then lists as a modified tracked path of
    the superproject. No fix authorises such a path, so a handoff capture
    would reject it as out of scope. This forces each submodule back to the
    commit the superproject records, discarding changes to *tracked* files
    only: untracked files are kept, which matters because
    :func:`copy_missing_submodule_files_from_devtool` places tarball-only
    build inputs there.

    Unlike ``cve_corrector``'s ``reset_submodules`` this never fetches,
    updates or cleans: it is offline, and a submodule that is not an
    initialised repository, or whose recorded commit is unavailable, is left
    as it is. Submodules of submodules are reset too, because git reports the
    outer one as modified while any inner one is.
    """
    if _depth >= _MAX_SUBMODULE_DEPTH:
        return
    for submodule in sorted(_get_submodule_paths(workspace_path)):
        directory = workspace_path / submodule
        if not _is_own_repository(directory):
            continue
        recorded = run_capture(
            ['git', 'rev-parse', '--verify', '--quiet', f'HEAD:{submodule}'],
            cwd=workspace_path)
        commit = recorded.stdout.strip()
        if recorded.returncode != 0 or not commit:
            continue
        result = run_capture(
            ['git', 'checkout', '--quiet', '--force', '--detach', commit],
            cwd=directory)
        if result.returncode != 0:
            logger.warning("Could not reset submodule %s to %s: %s", submodule,
                           commit[:12], result.stderr.strip())
            continue
        reset_submodule_worktrees(directory, _depth + 1)


def copy_missing_files_from_devtool(workspace_path: Path) -> None:
    """Copy files present in devtool but missing from the CVE branch.

    Release tarballs contain generated autotools files (configure, Makefile.in,
    m4/*.m4, etc.) and secondary-tarball payloads (e.g. libxml2's ``xmlconf/``
    W3C conformance suite fetched via a second ``SRC_URI`` entry) that are
    committed on the devtool branch but do not exist on the upstream-history
    CVE branch. Switching to the CVE branch therefore strips them, and the
    build (do_configure/do_compile) then fails on the missing files. This
    copies them across from the devtool branch without tracking them, so the
    build succeeds on the CVE branch too. It is a no-op when nothing is
    missing (e.g. when already on the devtool branch).

    Files under registered submodule paths are skipped here — those are tracked
    by git submodule and must not be overwritten with regular file copies. The
    tarball-only files inside initialised submodules are handled separately by
    :func:`copy_missing_submodule_files_from_devtool`, which this calls first.

    Files under paths that HEAD tracks as symlinks are also skipped — release
    tarballs dereference symlinks into real directories, and copying those
    files would clobber the symlink and break subsequent cherry-picks.
    """
    copy_missing_submodule_files_from_devtool(workspace_path)
    devtool_files = run_capture(
        ['git', 'ls-tree', '-r', '--name-only', 'devtool'], cwd=workspace_path)
    if devtool_files.returncode != 0:
        return
    cve_files = run_capture(
        ['git', 'ls-tree', '-r', '--name-only', 'HEAD'], cwd=workspace_path)
    if cve_files.returncode != 0:
        return

    cve_set = set(cve_files.stdout.strip().splitlines())
    submodule_paths = _get_submodule_paths(workspace_path)

    # Collect paths that HEAD tracks as symlinks (git mode 120000). Release
    # tarballs dereference symlinks into real directories, so the devtool
    # branch lists the symlink target's contents (e.g.
    # tutorial/swift/swift-dep/Sources/*.swift) as regular files. Copying
    # those out of devtool would clobber the symlink with a real directory,
    # leaving a staged deletion + untracked dir that blocks every subsequent
    # cherry-pick. Skip anything living under a HEAD symlink: the symlink
    # already resolves to an in-tree path, so nothing is actually missing.
    symlink_prefixes: tuple[str, ...] = ()
    cve_tree = run_capture(
        ['git', 'ls-tree', '-r', 'HEAD'], cwd=workspace_path)
    if cve_tree.returncode == 0:
        symlinks = []
        for line in cve_tree.stdout.strip().splitlines():
            # Format: "<mode> <type> <hash>\t<path>"
            meta, _, path = line.partition('\t')
            if path and meta.split(' ', 1)[0] == '120000':
                symlinks.append(path + '/')
        symlink_prefixes = tuple(symlinks)

    missing = [f for f in devtool_files.stdout.strip().splitlines()
               if f not in cve_set
               and not any(f == sm or f.startswith(sm + '/')
                           for sm in submodule_paths)
               and not (symlink_prefixes and f.startswith(symlink_prefixes))]
    if not missing:
        return

    logger.info("Copying %s missing file(s) from devtool branch", len(missing))
    # A single `git checkout devtool -- <paths...>` instead of one subprocess
    # per file: each subprocess spawn dominates the cost for trees with many
    # missing files (generated autotools output, secondary-tarball payloads
    # such as libxml2's xmlconf/ suite can be hundreds of files), so batching
    # cuts this from O(files) process spawns to one. Chunked to stay under
    # typical platform argv-length limits (ARG_MAX) for very large file sets.
    checkout_failed: list[str] = []
    for chunk in _chunked(missing, _CHECKOUT_BATCH_SIZE):
        result = run_capture(
            ['git', 'checkout', 'devtool', '--', *chunk], cwd=workspace_path)
        if result.returncode != 0:
            checkout_failed.extend(chunk)
    succeeded = [f for f in missing if f not in checkout_failed]
    if checkout_failed:
        logger.warning(
            "Failed to copy %s of %s missing file(s) from devtool branch",
            len(checkout_failed), len(missing))
    if not succeeded:
        return
    # Unstage so they remain as untracked working-tree files
    for chunk in _chunked(succeeded, _CHECKOUT_BATCH_SIZE):
        run_capture(['git', 'reset', 'HEAD', *chunk], cwd=workspace_path)

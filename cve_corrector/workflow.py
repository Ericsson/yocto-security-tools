# Copyright (C) 2026 Ericsson AB
# SPDX-License-Identifier: MIT
"""Main workflow functions for CVE corrector."""
import contextlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

from .bitbake_ops import check_cve_patch_in_src_uri, check_cve_status, get_state_dir
from .blame import check_vulnerability_origin, filter_version_bump_commits
from .cherry_pick import (
    apply_series,
    apply_single_commits,
    cherry_pick_to_devtool,
    dependent_chain_commits,
    find_least_conflict_commit,
    reset_devtool_to_base,
    standalone_candidates,
)
from .git_ops import (
    cherry_pick_command,
    copy_missing_files_from_devtool,
    detect_monorepo_subproject,
    find_exact_tag,
    git_clean_workspace,
    has_conflict_state,
    is_ancestor_of_head,
    is_bad_object,
    is_merge_commit,
    merge_mainline_guidance,
    remove_git_only_build_triggers,
    try_cherry_pick,
)
from .meta_layer import create_layer_commit, write_cve_status
from .patch_ops import update_patches_with_metadata
from .ptest import check_ptest_in_recipe, compare_ptest_results, run_ptest
from .recipe_ops import (
    layer_recipe_file,
    recipe_bbappends,
    relocate_new_bbappends,
    remove_bbappend_leaks,
    resolve_bbappend_dir,
    restore_bbappend_extras,
    save_bbappend_extras,
    seed_versioned_bbappend,
    snapshot_src_uri,
)
from .state import (
    AlreadyAppliedError,
    BuildError,
    BuildPreexistingError,
    ConflictError,
    GitError,
    IgnoredByStatusError,
    MetadataError,
    NotApplicableError,
    PatchError,
    PtestError,
    PtestPreexistingError,
    WorkflowState,
    save_progress,
    save_workflow_state,
)
from .ui import (
    print_build_failure_instructions,
    print_conflict_instructions,
    print_edit_instructions,
    print_manual_instructions,
)
from .utils import logger, run_cmd, run_cmd_capture
from .workspace import (
    collect_fix_commit_paths,
    prepare_cve_branch,
    setup_devtool_workspace,
    setup_upstream_remote,
)


def _sources_of(detail: dict) -> list[str]:
    """Return the normalized source list for a hash_details entry.

    The ``source`` field may be a single name or a comma-joined string
    (e.g. ``"debian, osv"``) when the same commit was reported by several
    feeds. Returns lowercased, stripped source names.
    """
    return [s.strip().lower()
            for s in (detail.get('source') or '').split(',')
            if s.strip()]


def filter_by_skip_sources(cve_info: dict, skip_sources: list[str]) -> dict:
    """Drop fix commits uniquely attributed to skipped sources.

    Lenient (AND) semantics: a commit is removed only when *every* source
    that reported it is in ``skip_sources``. A commit corroborated by at
    least one non-skipped source is kept — so ``--skip-source osv`` will not
    discard a hash that Debian also vouched for.

    Filtering is driven by ``hash_details`` (the only field carrying source
    attribution); the flat ``hashes`` list is rebuilt from the survivors.
    A commit is dropped from ``hashes`` only when it appears in
    ``hash_details`` and all of its sources are skipped — hashes with no
    ``hash_details`` entry are left untouched (we cannot attribute them).

    Series are not filtered: a series is an ordered set of commits that must
    all be applied — from a pull request, or from repeated ``--fix-url`` —
    and it carries only ``pull_url``/``commits`` (plus, for a PR, the ``cli``
    source recorded in ``hash_details``); provenance for individual series
    commits cannot be reliably attributed here, so series entries pass
    through unfiltered.

    Args:
        cve_info: Per-CVE metadata dict (not mutated).
        skip_sources: Source names to skip (case-insensitive).

    Returns:
        A new cve_info dict with filtered ``hashes``/``hash_details``.
    """
    if not skip_sources:
        return cve_info

    skip = {s.strip().lower() for s in skip_sources if s.strip()}
    if not skip:
        return cve_info

    hash_details = cve_info.get('hash_details', []) or []

    kept_details = []
    dropped_hashes = set()
    for detail in hash_details:
        srcs = _sources_of(detail)
        # Drop only when every attributed source is skipped (and at least
        # one source is known — unattributed commits are always kept).
        if srcs and all(s in skip for s in srcs):
            if detail.get('hash'):
                dropped_hashes.add(detail['hash'])
            logger.info("Skipping commit %s (source: %s)",
                        (detail.get('hash') or '?')[:12],
                        detail.get('source') or 'unknown')
            continue
        kept_details.append(detail)

    new_info = dict(cve_info)
    new_info['hash_details'] = kept_details
    new_info['hashes'] = [h for h in (cve_info.get('hashes', []) or [])
                          if h not in dropped_hashes]
    return new_info


def _rename_new_wildcard_bbappends(meta_layer: Path | None, recipe: str,
                                   version: str | None,
                                   pre_existing: set[Path]) -> None:
    """Rename wildcard bbappends created by this run to a versioned name.

    ``devtool update-recipe -a <layer> -w <recipe>`` always targets a
    ``{recipe}_%.bbappend`` path. If one already existed before this call
    (``pre_existing``), devtool merges the new content into it in place —
    that file must be left as a wildcard bbappend, since it may carry
    content (e.g. an earlier CVE fix) meant to apply to every recipe
    version. Only a bbappend that did *not* exist beforehand — i.e. one
    devtool just created — is renamed to a version-pinned name.
    """
    if not version or not meta_layer:
        return
    for wc in meta_layer.rglob(f'{recipe}_%.bbappend'):
        if wc in pre_existing:
            continue
        versioned = wc.with_name(f'{recipe}_{version}.bbappend')
        wc.rename(versioned)
        logger.info("Renamed %s -> %s", wc.name, versioned.name)


def _kill_bitbake_server() -> None:
    """Kill any running bitbake server and all child processes."""
    import os
    import signal
    import time
    builddir = os.environ.get('BUILDDIR', os.environ.get('BBPATH', ''))
    if not builddir:
        run_cmd(['bitbake', '--kill-server'], timeout=30)
        return
    lockfile = Path(builddir) / 'bitbake.lock'
    if not lockfile.exists():
        run_cmd(['bitbake', '--kill-server'], timeout=30)
        return
    try:
        pid = int(lockfile.read_text().strip())
        # Kill entire process group to catch workers and child processes
        try:
            os.killpg(os.getpgid(pid), signal.SIGTERM)
        except (ProcessLookupError, PermissionError, OSError):
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.kill(pid, signal.SIGTERM)
        time.sleep(3)
        # Force-kill stragglers
        with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
            os.killpg(os.getpgid(pid), signal.SIGKILL)
        with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
            os.kill(pid, signal.SIGKILL)
    except (ValueError, ProcessLookupError, PermissionError, OSError):
        pass
    # Remove all stale IPC files so a fresh server starts cleanly
    build = Path(builddir)
    for pattern in ('bitbake.sock', 'bitbake.lock', 'hashserve.sock'):
        (build / pattern).unlink(missing_ok=True)
    time.sleep(2)


def _current_branch(path: Path) -> str:
    """Return the current branch name at ``path``, or '' if detached/unknown."""
    result = run_cmd_capture(['git', 'branch', '--show-current'], cwd=path)
    return result.stdout.strip() if result.returncode == 0 else ''


def _ensure_devtool_branch(workspace_path: Path) -> None:
    """Ensure the workspace source tree is on the devtool branch.

    After agent conflict resolution, the tree may be left on the CVE branch.
    devtool finish requires the devtool branch to generate patches correctly.
    """
    current = _current_branch(workspace_path)
    if current != 'devtool':
        logger.warning("⚠ Agent switched to %s branch — forcing back to devtool",
                       current or '(detached)')
        if run_cmd(['git', 'checkout', '-f', 'devtool'], cwd=workspace_path) != 0:
            raise GitError("Failed to checkout devtool branch for finish step")


def _ensure_layer_branch(meta_layer: Path) -> None:
    """Ensure the target meta-layer is on a branch (not detached HEAD).

    devtool finish commits into the meta-layer, which requires a branch.
    A detached HEAD causes a cryptic git failure at the end of the workflow.
    """
    if not _current_branch(meta_layer):
        raise GitError(
            f"Meta-layer {meta_layer} has detached HEAD. "
            f"Check out a branch (e.g. 'git checkout <branch>') before running."
        )


def _clean_and_reset_sstate(workspace_path: Path, recipe: str) -> None:
    """Remove stale workspace artifacts, then invalidate the recipe's sstate.

    Whenever we remove files from the workspace before a build, we must reset
    the recipe's sstate — the two go together. ``git clean -fdx`` drops every
    ignored/untracked build artifact from the workspace and
    remove_git_only_build_triggers drops git-only files; if the recipe's sstate
    is left valid after that, the next build setscene-restores ``do_configure``
    WITHOUT re-creating the run-time files it produces (e.g. busybox's
    ``${B}/.config.orig``, consumed by ``do_compile``), and the build dies with
    ``cp: cannot stat '.config.orig'``. ``bitbake -c cleansstate`` drops the
    sstate too, forcing ``do_configure`` to actually execute again and
    regenerate those files. The recipe recompiles from source either way, so
    the only added cost is one ``do_configure`` execution.
    """
    git_clean_workspace(workspace_path, remove_ignored=True)
    copy_missing_files_from_devtool(workspace_path)
    remove_git_only_build_triggers(workspace_path)
    run_cmd(['bitbake', '-c', 'cleansstate', recipe])


def _run_build_step(state: WorkflowState) -> None:
    """Build recipe after patch, saving progress on failure."""
    if state.skip_build:
        logger.info("Skipping build")
        return
    logger.info("Building %s", state.recipe)
    _clean_and_reset_sstate(state.workspace_path, state.recipe)
    before_build = _capture_tracked_paths(state.workspace_path)
    build_result = run_cmd(['devtool', 'build', state.recipe])
    after_build = _capture_tracked_paths(state.workspace_path)
    _track_generated_paths(state, before_build, after_build)
    if build_result != 0:
        save_progress(state, 'build_after_patch')
        print_build_failure_instructions(state.workspace_path, state.recipe)
        raise BuildError(f"Build failed for {state.recipe}")


def _capture_tracked_paths(workspace_path: Path) -> set[str]:
    """Capture tracked dirt only for a real repository (unit-test friendly)."""
    if not (workspace_path / '.git').exists():
        return set()
    from shared.handoff import capture_handoff_state
    return set(capture_handoff_state(workspace_path).tracked_paths)


def _track_generated_paths(state: WorkflowState, before: set[str], after: set[str]) -> None:
    """Merge paths that appeared between ``before`` and ``after`` into state."""
    state.known_generated_paths = sorted(
        set(state.known_generated_paths) | (after - before))


def _log_ptest_debug_conf() -> None:
    """Log the location of the preserved ptest debug local.conf, if it exists."""
    import os
    bbpath = os.environ.get('BBPATH', '')
    if not bbpath:
        return
    debug_conf = Path(bbpath.split(':')[0]) / 'conf' / 'local.conf.ptest-debug'
    if debug_conf.exists():
        logger.error(
            "Preserved local.conf with test settings: %s", debug_conf
        )


def _run_ptest_step(state: WorkflowState) -> str | None:
    """Run ptest after patch, returning ptest output or None."""
    if state.skip_ptest:
        logger.info("Skipping ptest")
        return None
    logger.info("Running ptest for %s (after patch)", state.recipe)
    before_ptest = _capture_tracked_paths(state.workspace_path)
    try:
        ptest_after = run_ptest(state.recipe)
    except BuildPreexistingError:
        after_ptest = _capture_tracked_paths(state.workspace_path)
        _track_generated_paths(state, before_ptest, after_ptest)
        save_progress(state, 'build_after_patch')
        print_build_failure_instructions(state.workspace_path, state.recipe)
        raise BuildError(f"Test image build failed for {state.recipe}") from None
    after_ptest = _capture_tracked_paths(state.workspace_path)
    _track_generated_paths(state, before_ptest, after_ptest)
    # Persist the post-patch summary — which includes the `Failing cases:` list
    # — to state *before* any save_progress/raise below, so a regression
    # surfaces the exact failing cases in the agent's context (save_progress
    # serializes state.ptest_after). Setting it only on the success path left
    # the saved state's ptest_after as None precisely when the agent needs it.
    state.ptest_after = ptest_after
    if ptest_after:
        logger.info("✓ Ptest completed: %s", ptest_after)
        if state.ptest_before:
            logger.info("Before: %s", state.ptest_before)
            logger.info("After: %s", ptest_after)
            if not compare_ptest_results(state.ptest_before, ptest_after):
                logger.error("Ptest failures increased after patch. Fix the patch to correct the failing test cases.")
                logger.error("cd %s", state.workspace_path)
                _log_ptest_debug_conf()
                save_progress(state, 'ptest_after_patch')
                raise PtestError("Ptest failures increased after patch")
    elif state.ptest_before:
        logger.error("Post-patch ptest failed to run. Fix the patch.")
        logger.error("cd %s", state.workspace_path)
        _log_ptest_debug_conf()
        save_progress(state, 'ptest_after_patch')
        raise PtestError("Post-patch ptest failed to run")
    return ptest_after


def _make_should_run(state: WorkflowState):
    """Return a function that checks whether a step should run based on resume state."""
    steps = ['cherry_pick_to_devtool', 'build_after_patch', 'ptest_after_patch', 'finish']

    if state.current_step and state.current_step not in steps:
        logger.warning("Unknown resume step '%s', running all steps", state.current_step)

    def should_run(step):
        if not state.current_step or state.current_step not in steps:
            return True
        return steps.index(step) >= steps.index(state.current_step)
    return should_run


def finish_cve_workflow(state: WorkflowState) -> None:
    """Complete CVE workflow: build, test, generate patch, and commit.

    Args:
        state: WorkflowState with all necessary context

    Raises:
        SystemExit: On build, ptest, or git operation failure
    """
    should_run = _make_should_run(state)

    # Always re-transfer CVE commits when resuming from build/ptest errors.
    # The AI agent may have amended the commit on the CVE branch to fix the
    # error, so the devtool branch needs the updated patch. Reset devtool
    # back to its pre-patch base first — reusing cherry_pick_to_devtool's
    # git-am transfer against a devtool branch that still holds the stale
    # patch from the previous attempt makes collect_cve_commits' git-cherry
    # patch-id comparison see it as already applied and abort the resume
    # with AlreadyAppliedError instead of re-transferring the updated fix.
    if should_run('cherry_pick_to_devtool'):
        cherry_pick_to_devtool(state)
    elif state.current_step in ('build_after_patch', 'ptest_after_patch'):
        if not reset_devtool_to_base(state.workspace_path):
            raise GitError("Failed to reset devtool branch before re-transfer")
        cherry_pick_to_devtool(state)

    if should_run('build_after_patch'):
        _run_build_step(state)

    ptest_after = None
    if should_run('ptest_after_patch'):
        ptest_after = _run_ptest_step(state)

    ptest_output = (f"Before: {state.ptest_before}\nAfter: {ptest_after}"
                    if state.ptest_before and ptest_after else None)

    state_file = get_state_dir() / f"{state.workspace_path.name}.json"

    logger.info("Cleaning workspace")
    run_cmd(['git', 'clean', '-fdx', '-e', 'oe-local-files'],
            cwd=state.workspace_path)
    # Restore modified tracked files (e.g. autotools-regenerated Makefile.in)
    # so devtool finish doesn't choke exporting them to a partial temp dir.
    run_cmd(['git', 'checkout', '.'], cwd=state.workspace_path)

    if should_run('finish'):
        # Pre-flight: meta-layer must be on a branch for devtool finish to commit.
        if state.meta_layer:
            _ensure_layer_branch(state.meta_layer)
        # Ensure we're on the devtool branch — devtool finish uses it to
        # generate patches.  The agent may have left us on the CVE branch.
        _ensure_devtool_branch(state.workspace_path)
        saved_extras = save_bbappend_extras(state.meta_layer, state.recipe)
        pre_finish_entries = snapshot_src_uri(state.meta_layer, state.recipe)
        # Where the bbappend must end up (existing bbappend, BBFILES_DYNAMIC
        # layout such as meta-lts-collab, or --bbappend-dir), decided before
        # devtool writes its own copy at the path it computes.
        bbappend_dir = resolve_bbappend_dir(
            state.meta_layer, state.recipe,
            Path(state.bbappend_dir) if state.bbappend_dir else None)
        pre_finish_bbappends = recipe_bbappends(state.meta_layer, state.recipe)
        # The layer provides the selected recipe version itself (e.g.
        # liburcu 0.13.4/0.15.3/0.15.7 side by side in one layer): the fix
        # belongs in that version's own bbappend and ${BP} patch directory,
        # never in a <recipe>_%.bbappend shared by every version — nor
        # renamed by _rename_new_wildcard_bbappends onto an existing
        # <recipe>_<version>.bbappend, replacing its content.
        layer_bb = layer_recipe_file(state.meta_layer, state.recipe) if state.bbappend else None
        versioned = layer_bb.with_suffix('.bbappend') if layer_bb else None
        if state.bbappend:
            logger.info("Creating bbappend for %s in %s", state.recipe, state.meta_layer)
            if versioned is not None:
                # Without -w, devtool targets <FILE stem>.bbappend itself.
                logger.info("Layer provides the selected recipe, using %s", versioned.name)
                seed_versioned_bbappend(versioned)
            if run_cmd(['devtool', 'update-recipe', '-a', str(state.meta_layer),
                        *([] if versioned else ['-w']), state.recipe]) != 0:
                save_progress(state, 'finish')
                raise GitError("Git operation failed")
            if versioned is None:
                # Only rename wildcard bbappends devtool just created; a
                # pre-existing one (e.g. an earlier CVE fix) is meant for
                # every recipe version.
                _rename_new_wildcard_bbappends(
                    state.meta_layer, state.recipe, state.version, pre_finish_bbappends)
            if run_cmd(['devtool', 'reset', state.recipe]) != 0:
                logger.warning("devtool reset failed, continuing anyway")
        else:
            logger.info("Running devtool finish %s %s", state.recipe, state.meta_layer)
            # Kill stale bitbake server (e.g. from ptest image build) so
            # devtool finish gets a fresh server that picks up workspace changes.
            _kill_bitbake_server()
            ret = run_cmd(['devtool', 'finish', '-f', '-n',
                           state.recipe, str(state.meta_layer)],
                          timeout=600)
            if ret == -1:
                logger.warning("devtool finish timed out — killing bitbake "
                               "server and retrying")
                _kill_bitbake_server()
                ret = run_cmd(['devtool', 'finish', '-f', '-n',
                               state.recipe, str(state.meta_layer)],
                              timeout=600)
            if ret != 0:
                save_progress(state, 'finish')
                raise GitError("Git operation failed")
        if versioned is None:
            # devtool's placement next to the layer's own recipe is already
            # right for a versioned bbappend.
            relocate_new_bbappends(state.meta_layer, state.recipe, bbappend_dir,
                                   pre_finish_bbappends)
        restore_bbappend_extras(state.meta_layer, state.recipe, saved_extras)
        remove_bbappend_leaks(state.meta_layer, state.recipe, pre_finish_entries)

    update_patches_with_metadata(state)

    used_commits = (state.series_state or {}).get('commits') or [state.commit_hash]
    committed = create_layer_commit(state.meta_layer, state.recipe, state.cve_id,
                                    ptest_output, state.skip_confirm,
                                    hash_details=state.hash_details,
                                    series_state=state.series_state,
                                    used_commits=used_commits,
                                    sign_off=state.sign_off)

    if not committed and state.meta_layer:
        # Check if there were actually no changes (vs user cancelled)
        result = run_cmd_capture(
            ['git', 'status', '--porcelain'], cwd=state.meta_layer)
        if not result.stdout.strip():
            # No changes at all — write CVE_STATUS instead
            subject = run_cmd_capture(
                ['git', 'log', '-1', '--format=%s', state.commit_hash],
                cwd=state.workspace_path if state.workspace_path.exists() else state.meta_layer
            ).stdout.strip()
            reason = (f"Upstream fix ({state.commit_hash[:12]}: {subject}) produces "
                      f"no net changes after conflict resolution — "
                      f"code already matches the fixed version")
            write_cve_status(state.meta_layer, state.recipe, state.cve_id,
                             reason, skip_confirm=state.skip_confirm,
                             sign_off=state.sign_off)
            if state_file.exists():
                state_file.unlink()
            logger.info("CVE_STATUS written for %s — no patch needed", state.cve_id)
            raise AlreadyAppliedError("CVE already applied")
        else:
            # User cancelled — just exit cleanly
            if state_file.exists():
                state_file.unlink()
            logger.info("Commit cancelled by user. Changes remain in meta-layer working tree.")
            return

    if state_file.exists():
        state_file.unlink()

    logger.info("✓ Successfully corrected %s", state.cve_id)


def continue_from_conflict() -> WorkflowState:
    """Continue CVE correction after manual conflict resolution."""
    state_dir = get_state_dir()
    state_files = [path for path in state_dir.glob('*.json')
                   if not path.name.endswith('.handoff.json')]
    if not state_files:
        logger.error("No saved state found. Run without --continue first.")
        raise MetadataError("Metadata error")

    if len(state_files) > 1:
        names = ', '.join(sf.name for sf in state_files)
        logger.error(
            "Multiple state files found (%s). Specify which CVE to resume with "
            "--cve-id or remove the unwanted state files from %s.",
            names, state_dir)
        raise MetadataError("Ambiguous resume state — multiple CVEs in progress")

    with open(state_files[0], encoding='utf-8') as f:
        data = json.load(f)

    state = WorkflowState.from_dict(data)
    logger.info("Resuming %s for %s...", state.cve_id, state.recipe)
    if state.current_step:
        logger.info("Resuming from step: %s", state.current_step)
    if state.series_state:
        applied = len(state.series_state.get('applied_commits', []))
        remaining = len(state.series_state.get('remaining_commits', []))
        logger.info("Series state: %d commits applied, %d remaining", applied, remaining)
    logger.info("Working in: %s", state.workspace_path)

    logger.info("Cleaning old build data")
    git_clean_workspace(state.workspace_path)

    if state.current_step != 'ptest_after_patch':
        # Check for actual unmerged (conflicted) files, not just any dirty file.
        # Modified files (e.g. autotools-generated configure) are normal.
        result = run_cmd_capture(['git', 'status', '--porcelain'], cwd=state.workspace_path)
        has_conflicts = any(
            line and len(line) >= 2 and ('U' in line[:2] or line[:2] == 'DD' or line[:2] == 'AA')
            for line in result.stdout.splitlines()
        )
        if has_conflicts:
            logger.error("Conflicts still present. Please resolve first.")
            raise ConflictError("Conflict detected")

    if state.series_state and state.series_state.get('remaining_commits'):
        logger.info("Continuing series application")
        remaining_commits: list = state.series_state['remaining_commits']
        # Check if git cherry-pick --continue already applied them
        log_result = run_cmd_capture(
            ['git', 'log', '--oneline', 'original-version..HEAD'],
            cwd=state.workspace_path)
        applied_log = log_result.stdout if log_result.returncode == 0 else ''
        remaining_commits = [c for c in remaining_commits if c[:8] not in applied_log]
        if not remaining_commits:
            logger.info("All remaining commits already applied (via cherry-pick --continue)")
        for idx, commit_hash in enumerate(remaining_commits, 1):
            if is_bad_object(state.workspace_path, commit_hash):
                logger.warning("[%d/%d] Skipping %s (bad object)",
                               idx, len(remaining_commits), commit_hash[:8])
                continue
            logger.info("[%d/%d] Cherry-picking %s...",
                        idx, len(remaining_commits), commit_hash[:8])
            if not try_cherry_pick(state.workspace_path, commit_hash,
                                   subproject=state.subproject,
                                   mainline_parent=state.mainline_parent):
                logger.error("Failed at commit %s", commit_hash[:8])
                state.series_state['remaining_commits'] = remaining_commits[idx:]
                save_workflow_state(state)
                print_conflict_instructions(state.workspace_path, state.recipe)
                raise ConflictError("Conflict detected")
        logger.info("✓ All remaining commits applied successfully")

    # After conflict resolution, transfer commits to devtool branch.
    # Only reset to cherry_pick_to_devtool if we haven't passed that step yet.
    post_conflict_steps = {'cherry_pick_to_devtool', 'build_after_patch',
                           'ptest_after_patch', 'finish'}
    if state.current_step not in post_conflict_steps:
        state.current_step = 'cherry_pick_to_devtool'
    return state


@dataclass
class WorkflowConfig:
    """Configuration parameters for CVE workflow initialization.

    Attributes:
        require_all_commits: When True, the fix commits form an ordered
            dependent chain that must apply in full (set by passing
            ``--fix-url`` more than once). A partial application is reported
            as a conflict instead of falling back to applying a single
            commit, which would leave the CVE only partially fixed.
    """
    mirror_path: Path | None
    mirror_dir: Path | None
    meta_layer: Path | None
    skip_build: bool
    clean: bool
    skip_ptest: bool
    edit_mode: bool
    manual_mode: bool = False
    bbappend: bool = False
    bbappend_dir: Path | None = None
    skip_cve_applicability: bool = False
    skip_confirm: bool = False
    require_all_commits: bool = False
    sign_off: bool = False
    premirror: str | None = None
    mainline_parent: int | None = None


def _handle_failed_series(workspace_path, best_series, make_state, recipe):
    """Handle partial series application by setting up conflict state."""
    run_cmd(['git', 'cherry-pick'] + best_series['commits'], cwd=workspace_path)
    state = make_state(best_series['failed_at'], best_series)
    save_workflow_state(state)
    print_conflict_instructions(workspace_path, recipe, best_series)
    logger.error("Conflict at commit %s", best_series['failed_at'][:8])
    raise ConflictError("Conflict detected")


def _handle_no_clean_apply(workspace_path, hashes, series, make_state, recipe,
                           require_all_commits=False, mainline_parent=None,
                           had_chain=False):
    """Handle case where no commit applied cleanly.

    Args:
        workspace_path: Path to the git repository.
        hashes: Candidates still safe to apply individually — chain members
            must already have been filtered out by the caller.
        series: Series dicts that were attempted.
        make_state: Factory for the resumable workflow state.
        recipe: Recipe name, for the conflict instructions.
        require_all_commits: Caller declared the commits a dependent chain.
        mainline_parent: 1-based parent index to pick a merge commit against,
            or None for an ordinary commit.
        had_chain: The fix included a multi-commit series, so an empty
            ``hashes`` means every candidate was a chain member rather than
            that no candidate existed.

    Raises:
        ConflictError: A conflict was materialized in the workspace and is
            waiting for manual (or AI-assisted) resolution.
        PatchError: The fix could not be applied at all and no conflict state
            exists, so there is nothing to resolve. Reported separately so
            callers do not send a resolver into a clean workspace.
    """
    if series:
        logger.error("All commit series failed")
    if require_all_commits:
        # The commits form a dependent chain: picking the single
        # least-conflicting commit would produce a partial, wrong fix.
        logger.error("Dependent commit chain must be resolved as a whole — "
                     "resolve the conflict and resume with 'cve-corrector --continue'")
        raise ConflictError("Conflict detected")
    if not hashes and had_chain:
        # Every candidate belonged to a dependent chain, so there is nothing
        # left that is safe to try alone. Say so, rather than reporting the
        # generic "failed to apply any fix" and inviting a resolver to look for
        # an alternative commit that must not be used.
        logger.error(
            "The fix is a dependent commit chain and the chain did not apply; "
            "no commit in it may be applied on its own. Resolve the series "
            "conflict and resume with 'cve-corrector --continue'")
        raise ConflictError("Conflict detected")
    if hashes:
        best_hash, conflicts = find_least_conflict_commit(
            workspace_path, hashes, mainline_parent=mainline_parent)
        if best_hash is None:
            # Every candidate was skipped by find_least_conflict_commit
            # itself (e.g. each is a merge commit and no --mainline-parent
            # was supplied, so the diff against mainline is ambiguous) —
            # not one of them ever reached a cherry-pick attempt, so no
            # conflict state exists and no workflow state was ever saved.
            # Falling through to the generic ConflictError below would tell
            # cve_agent a resolvable conflict is waiting, but there is
            # nothing on disk for it to hand off against: the agent then
            # burns its full session timeout only to discover the missing
            # state via HANDOFF_MISSING, instead of failing fast with a
            # clear reason (regression: python3-ecdsa CVE-2026-33936,
            # python3-twisted CVE-2026-42304, both single merge-commit
            # fixes with no mainline_parent in their metadata).
            shipped = [commit for commit in hashes
                       if is_ancestor_of_head(workspace_path, commit)]
            if len(shipped) == len(hashes):
                # Every candidate is already in this version's history (iperf3
                # CVE-2026-71217 on blacksail: 3.22.1 contains 494dd377), not
                # a merge: either the fix shipped, or the metadata names the
                # wrong commit (regreSSHion, see is_ancestor_of_head). Only a
                # human can say which, so this stays a failure.
                listed = ", ".join(commit[:12] for commit in shipped[:3])
                logger.error("Every fix commit is already an ancestor of HEAD "
                             "(%s) — nothing could be attempted", listed)
                raise PatchError(
                    f"Every fix commit is already an ancestor of HEAD ({listed}): "
                    "the source may already contain the fix, or the CVE metadata "
                    "names the wrong commit; check which before marking the CVE "
                    "not affected; nothing to resolve")
            logger.error(
                "Every candidate commit is a merge commit requiring an "
                "explicit --mainline-parent, which was not supplied — "
                "nothing could be attempted")
            # Say how to choose, with a stable code cve_agent can classify.
            # Bounded: a metadata entry can list many candidate hashes.
            merges = ([commit for commit in hashes
                       if is_merge_commit(workspace_path, commit)][:3]
                      if mainline_parent is None else [])
            guidance = "\n".join(
                merge_mainline_guidance(workspace_path, commit) for commit in merges)
            raise PatchError(
                "All fix commits are ambiguous merge commits with no "
                "--mainline-parent supplied; nothing to resolve"
                + (f"\n{guidance}" if guidance else ""))
        if conflicts < float('inf'):
            logger.info("Applying commit %s with %s conflict(s)...",
                        best_hash[:8], conflicts)
            command = (cherry_pick_command(workspace_path, best_hash)
                       if mainline_parent is None else
                       cherry_pick_command(
                           workspace_path, best_hash, mainline_parent))
            run_cmd(command, cwd=workspace_path)
            # Only report a conflict when one actually exists. A cherry-pick
            # that git rejects before starting leaves a pristine workspace, and
            # claiming "conflict" there makes every resolver (human or AI) hunt
            # for conflict markers that were never written.
            if not has_conflict_state(workspace_path):
                logger.error(
                    "Cherry-pick of %s left no conflict state — nothing to "
                    "resolve; the commit could not be applied at all",
                    best_hash[:8])
                raise PatchError(
                    f"Cherry-pick of {best_hash[:12]} produced neither a "
                    f"successful apply nor a conflict to resolve")
            save_workflow_state(make_state(best_hash))
            print_conflict_instructions(workspace_path, recipe)
            raise ConflictError("Conflict detected")
    logger.error("Failed to apply any fix")
    raise ConflictError("Conflict detected")


def initialize_cve_workflow(
        cve_data: dict, cve_id: str, config: WorkflowConfig
) -> WorkflowState:
    """Initialize CVE correction workflow and apply fix commits.

    Sets up the devtool workspace, configures upstream remote, prepares the
    CVE branch, runs pre-patch verification (ptest and/or build), then
    applies the CVE fix commits via series or single cherry-picks.

    The pre-patch build verification is skipped when ptest is enabled for
    the recipe, since ptest already builds the recipe as part of its run.

    Args:
        cve_data: Dict of CVE metadata from JSON file
        cve_id: CVE identifier to process
        config: WorkflowConfig with all configuration options

    Returns:
        WorkflowState ready for finish_cve_workflow

    Raises:
        SystemExit: On conflict (EXIT_CONFLICT), pre-existing build failure
            (EXIT_BUILD_PREEXISTING), pre-existing ptest failure
            (EXIT_PTEST_PREEXISTING), or other errors
    """
    if cve_id not in cve_data:
        logger.error("CVE %s not found in metadata", cve_id)
        raise MetadataError("Metadata error")

    cve_info = cve_data[cve_id]
    recipe = cve_info.get('name')
    hashes = cve_info.get('hashes', [])
    hash_details = cve_info.get('hash_details', [])
    series = cve_info.get('series', [])
    transfer_config = cve_info.get('transfer', {})
    if not isinstance(transfer_config, dict) or set(transfer_config) - {
            'source_root_prefix', 'path_map'}:
        raise MetadataError("Invalid transfer configuration")
    source_prefix = transfer_config.get('source_root_prefix')
    path_map = transfer_config.get('path_map', {})
    if ((source_prefix is not None and not isinstance(source_prefix, str))
            or not isinstance(path_map, dict)
            or not all(isinstance(key, str) and isinstance(value, str)
                       for key, value in path_map.items())):
        raise MetadataError("Invalid transfer configuration")
    from .transfer import TransferError, validate_transfer_config
    try:
        validate_transfer_config(source_prefix, path_map)
    except TransferError as error:
        raise MetadataError(str(error)) from error

    if not recipe or (not hashes and not series):
        logger.error("CVE %s missing recipe name or fix commits/series", cve_id)
        raise MetadataError("Metadata error")

    logger.info("Processing %s for recipe: %s", cve_id, recipe)

    # Pre-flight: fail fast if the recipe already carries a CVE_STATUS entry
    # for this CVE marking it as Ignored (e.g. not-applicable-platform,
    # cpe-incorrect) or already Patched (e.g. fixed-version). This reflects
    # a human decision recorded in the recipe and must take priority over
    # attempting to backport a fix. Runs before the SRC_URI check since it
    # is the more authoritative signal.
    cve_status = check_cve_status(recipe, cve_id)
    if cve_status:
        status_state, raw_value = cve_status
        if status_state in ('Ignored', 'Patched'):
            logger.info("CVE %s: CVE_STATUS marks recipe as %s — %s",
                        cve_id, status_state, raw_value)
            raise IgnoredByStatusError(
                f"CVE_STATUS marks {cve_id} as {status_state}: {raw_value}")

    # Pre-flight: fail fast if the CVE patch is already listed in the
    # recipe's SRC_URI (e.g. CVE-2024-1234.patch). This is cheaper than
    # setting up the devtool workspace and catches the common case of a
    # CVE that was already backported by a previous run or another commit.
    existing_patch = check_cve_patch_in_src_uri(recipe, cve_id)
    if existing_patch:
        logger.info("CVE %s: already patched in recipe SRC_URI — %s",
                    cve_id, existing_patch)
        raise AlreadyAppliedError("CVE already applied")

    # Pre-flight: fail fast if the meta-layer is on a detached HEAD, before the
    # expensive devtool modify / ptest / build steps. devtool finish needs a
    # branch to commit the CVE patch onto; catching it here avoids wasting a
    # full build+ptest cycle only to fail at the finish step (see
    # _ensure_layer_branch, also re-checked before finish as a safety net).
    if config.meta_layer:
        _ensure_layer_branch(config.meta_layer)

    workspace_path, version = setup_devtool_workspace(
        recipe, config.clean, config.skip_ptest)
    mirror_name = setup_upstream_remote(
        workspace_path, config.mirror_path, config.mirror_dir,
        recipe, hash_details, series,
        references=cve_info.get('references', []),
        premirror=config.premirror)

    # Detect monorepo layout (e.g. GStreamer monorepo with subprojects/)
    subproject = None
    if mirror_name and version:
        result = run_cmd_capture(['git', 'tag'], cwd=workspace_path)
        tags = result.stdout.strip().split('\n') if result.stdout.strip() else []
        search_version = re.sub(r"^\d+_", "", version.replace("p", "_P"))
        tag = find_exact_tag(tags, search_version)
        if tag:
            subproject = detect_monorepo_subproject(
                workspace_path, tag, mirror_name, recipe=recipe)

    # Mirror lookup for submodules uses the same directory the superproject's
    # mirror came from: --mirror-dir when given, else the parent of an explicit
    # --mirror-path.
    submodule_mirror_dir = config.mirror_dir
    if submodule_mirror_dir is None and config.mirror_path:
        submodule_mirror_dir = config.mirror_path.parent
    checkout_ok, skipped = prepare_cve_branch(
        workspace_path, version, cve_id, subproject=subproject,
        hash_details=hash_details, mirror_dir=submodule_mirror_dir,
        protected_paths=collect_fix_commit_paths(workspace_path, hashes, series),
        recipe=recipe)
    if skipped:
        logger.warning("Skipped %d devtool commit(s) during branch preparation", len(skipped))

    # Check if CVE is already fixed by an existing patch in the recipe
    # Exclude upstream history to avoid false positives when the full
    # upstream repo is fetched (only devtool-applied patches matter).
    log_cmd = ['git', 'log', '--grep', f'CVE: {cve_id}', '--format=%h %s',
               'original-version']
    remotes = run_cmd_capture(['git', 'remote'], cwd=workspace_path)
    remote_names = remotes.stdout.split()
    upstream_remotes = [r for r in remote_names if r.startswith('upstream')]
    if upstream_remotes:
        log_cmd.append('--not')
        log_cmd += [f'--remotes={r}' for r in upstream_remotes]
    existing = run_cmd_capture(log_cmd, cwd=workspace_path)
    if existing.stdout.strip():
        logger.info("CVE %s: already patched in recipe — %s",
                    cve_id, existing.stdout.strip().splitlines()[0])
        raise AlreadyAppliedError("CVE already applied")

    # The metadata sometimes records only the release commit (e.g. "Version
    # bump to 6.1.0") as the fix.  That is neither a usable patch nor a valid
    # basis for an applicability decision, so stop and ask for real fix
    # commits instead of skipping the CVE or backporting a version change.
    fix_commits = list(hashes) + [c for s in series for c in s.get('commits', [])]
    _, bumps = filter_version_bump_commits(workspace_path, fix_commits)
    if fix_commits and len(bumps) == len(fix_commits):
        logger.error(
            "CVE %s: every fix commit (%s) is a version bump/release commit, "
            "not the actual fix. The metadata is unreliable — supply the real "
            "fix with --fix-url or correct --cve-info.",
            cve_id, ', '.join(sha[:12] for sha in bumps))
        raise MetadataError("Fix commits are version bumps, not fixes")

    # Check if the vulnerable code exists in this recipe version
    if not config.skip_cve_applicability and version:
        not_applicable = check_vulnerability_origin(
            workspace_path, hashes, version, series)
        if not_applicable:
            logger.info("CVE %s: %s", cve_id, not_applicable)
            if config.meta_layer:
                if not config.skip_confirm:
                    print("\n⚠ Applicability check determined CVE is NOT applicable:")
                    print(f"  {not_applicable}")
                    response = input("Write CVE_STATUS to mark as not-applicable? [Y/n]: ").strip().lower()
                    if response and response != 'y':
                        logger.info("Skipping CVE_STATUS write, continuing with patch.")
                        # User disagrees — don't raise, continue with normal workflow
                    else:
                        write_cve_status(config.meta_layer, recipe, cve_id,
                                         not_applicable, skip_confirm=True,
                                         sign_off=config.sign_off)
                        raise NotApplicableError("CVE not applicable")
                else:
                    write_cve_status(config.meta_layer, recipe, cve_id,
                                     not_applicable, skip_confirm=True,
                                     sign_off=config.sign_off)
                    raise NotApplicableError("CVE not applicable")
            else:
                raise NotApplicableError("CVE not applicable")

    ptest_before = None
    if not config.skip_ptest and check_ptest_in_recipe(recipe):
        logger.info("Running ptest for %s (before patch)", recipe)
        ptest_before = run_ptest(recipe)
        if not ptest_before:
            logger.error("Failed to run pre-patch tests")
            raise PtestPreexistingError("Pre-patch ptest failed")
        # A truncated run with zero results is not a usable baseline —
        # treat it the same as a failed ptest so we skip regression
        # comparison rather than blocking on an unreliable before/after.
        if ptest_before.startswith('WARNING:') and 'PASSED: 0, FAILED: 0' in ptest_before:
            logger.warning("Pre-patch ptest was cut short with zero results — "
                           "no usable baseline, skipping ptest comparison")
            ptest_before = None
        elif 'FAILED:' in ptest_before and re.search(r'FAILED:\s*[1-9]', ptest_before):
            logger.warning("Pre-patch ptest has existing failures — recording baseline")
            logger.warning("Results: %s", ptest_before)
        if ptest_before:
            logger.info("Before: %s", ptest_before)

    if not config.skip_build and not ptest_before:
        logger.info("Pre-patch build verification for %s", recipe)
        # prepare_cve_branch removed files from the workspace (git-only build
        # triggers, and generated files dropped by the branch checkout); reset
        # the recipe's sstate so do_configure re-runs and regenerates run-time
        # artifacts rather than being setscene-restored without them.
        _clean_and_reset_sstate(workspace_path, recipe)
        if run_cmd(['devtool', 'build', recipe]) != 0:
            logger.error("Pre-patch build failed")
            raise BuildPreexistingError("Pre-patch build failed")
        logger.info("Pre-patch build OK, cleaning")
        run_cmd(['bitbake', '-c', 'clean', recipe])

    post_validation_tracked = _capture_tracked_paths(workspace_path)
    # No CVE commit has been applied yet, so every tracked worktree change at
    # this boundary is pre-existing corrector/build state (e.g. a
    # ``configure`` script `autotools-brokensep` regenerates in place during
    # the pre-patch build above), never something the cherry-pick is meant to
    # carry. Restore it now: left dirty, it makes git refuse to even start a
    # cherry-pick ("local changes would be overwritten by merge") before any
    # conflict state exists, which previously surfaced as a handoff that was
    # never written (HANDOFF_MISSING) — the conflict path's recovery assumed
    # a handoff had already been emitted. ``known_generated_paths`` below
    # still records this set so a later handoff recognizes any of it that
    # reappears as pre-existing, not an agent-authored change.
    if post_validation_tracked:
        from shared.handoff import restore_tracked_paths
        restore_tracked_paths(workspace_path, tuple(sorted(post_validation_tracked)))
    prepatch_generated_paths = sorted(post_validation_tracked)

    def make_state(commit_hash, series_state=None):
        state = WorkflowState(
            workspace_path=workspace_path, cve_id=cve_id, recipe=recipe,
            commit_hash=commit_hash,
            hash_details=hash_details,
            meta_layer=config.meta_layer,
            skip_build=config.skip_build, skip_ptest=config.skip_ptest,
            ptest_before=ptest_before, series_state=series_state,
            subproject=subproject, bbappend=config.bbappend,
            bbappend_dir=str(config.bbappend_dir) if config.bbappend_dir else None,
            version=version, sign_off=config.sign_off,
            mainline_parent=config.mainline_parent,
            known_generated_paths=list(prepatch_generated_paths))
        state.transfer_source_prefix = source_prefix
        state.transfer_path_map = dict(path_map)
        return state

    if config.manual_mode:
        state = make_state(hashes[0] if hashes else '')
        save_workflow_state(state)
        print_manual_instructions(workspace_path, recipe, hashes, series)
        raise SystemExit(0)

    success, successful_hash, best_series = False, None, None
    applied_series = None

    if series:
        success, successful_hash, best_series = apply_series(
            workspace_path, series)
        if success:
            # Preserve commit list for patch metadata (Upstream-Status per patch)
            for pr_series in series:
                commits = pr_series.get('commits', [])
                if successful_hash in commits:
                    applied_series = pr_series
                    break
        if not success and best_series:
            # The strictness flag deliberately does not travel into
            # series_state: the --continue path already applies every
            # remaining commit and fails on the first conflict.
            _handle_failed_series(
                workspace_path, best_series, make_state, recipe)

    # A dependent chain must apply in full, so never fall back to trying the
    # commits individually — one commit alone is a partial fix. `hashes` often
    # repeats a series' commits, so filter them out rather than trusting the
    # metadata to keep the two lists disjoint. Filtering only the chain members
    # keeps a genuinely independent candidate usable, which excluding every
    # hash whenever any series exists would not.
    solo_hashes = standalone_candidates(hashes, series)
    if not success and solo_hashes and not config.require_all_commits:
        success, successful_hash = apply_single_commits(
            workspace_path, solo_hashes, subproject=subproject,
            mainline_parent=config.mainline_parent)

    if not success:
        _handle_no_clean_apply(
            workspace_path, solo_hashes, series, make_state, recipe,
            require_all_commits=config.require_all_commits,
            mainline_parent=config.mainline_parent,
            had_chain=bool(dependent_chain_commits(series)))

    if config.edit_mode:
        save_workflow_state(make_state(successful_hash))
        print_edit_instructions(workspace_path, recipe, successful_hash or "")
        raise SystemExit(0)

    return make_state(successful_hash, applied_series)

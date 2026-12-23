# Copyright (C) 2026 Ericsson AB
# SPDX-License-Identifier: MIT
"""User-facing output and instructions for CVE corrector."""
from pathlib import Path


def _print_banner(title: str, workspace_path: Path, body: list[str]) -> None:
    """Print the shared banner/workspace/footer frame around instruction body lines.

    Args:
        title: Banner headline (e.g. "CONFLICT DETECTED - Manual resolution required")
        workspace_path: Path to devtool workspace source directory
        body: Lines to print between the workspace line and the footer, in order
    """
    print("=" * 60)
    print(title)
    print("=" * 60)
    print(f"\nSource directory: {workspace_path}")
    for line in body:
        print(line)
    print("=" * 60 + "\n")


def print_conflict_instructions(workspace_path: Path, recipe: str,
                                series_state: dict | None = None) -> None:
    """Print instructions for resolving conflicts."""
    body = []

    if series_state:
        total = len(series_state.get('commits', []))
        applied = len(series_state.get('applied_commits', []))
        remaining = len(series_state.get('remaining_commits', []))
        failed = series_state.get('failed_at', 'unknown')[:8]
        body.append(f"\nSeries progress: {applied}/{total} commits applied")
        body.append(f"Failed at commit: {failed}")
        body.append(f"Remaining commits: {remaining}")
        body.append("\nNote: After resolving conflicts and running 'git cherry-pick --no-edit --continue',")
        body.append("      git will automatically apply the remaining commits in the series.")

    body.append("\nResolve conflicts manually using:")
    body.append(f"  cd {workspace_path}")
    body.append("  git status                    # View conflicted files")
    body.append("  git diff                      # View conflicts")
    body.append("  git mergetool                 # Use merge tool to resolve")
    body.append("  git add <file>                # Mark as resolved")
    body.append("  git cherry-pick --no-edit --continue    # Complete cherry-pick")
    body.append(f"  devtool build {recipe}        # Test the build")
    body.append("\nAfter resolving conflicts, resume with:")
    body.append("  cve-corrector --continue")
    _print_banner("CONFLICT DETECTED - Manual resolution required", workspace_path, body)


def print_edit_instructions(workspace_path: Path, recipe: str, commit_hash: str) -> None:
    """Print instructions for edit mode."""
    body = [
        f"\nPatch from commit {commit_hash[:8]} has been applied.",
        "\nYou can now edit the changes:",
        f"  cd {workspace_path}",
        "  git log -1                    # View applied commit",
        "  git show                      # View changes",
        "  git add <file>                # Stage changes",
        "  git commit --amend            # Update commit",
        f"  devtool build {recipe}        # Test the build",
        "\nAfter editing, continue with:",
        "  cve-corrector --continue",
    ]
    _print_banner("EDIT MODE - Patch applied successfully", workspace_path, body)


def print_build_failure_instructions(workspace_path: Path, recipe: str) -> None:
    """Print instructions for resolving build failures after patch application."""
    body = [
        f"\nThe patch applied cleanly but the build failed for {recipe}.",
        "\nDebug and fix the build using:",
        f"  cd {workspace_path}",
        f"  devtool build {recipe}        # Reproduce the failure",
        "  # Fix the source code",
        "  git add <file>                # Stage your changes",
        "  git commit --amend            # Amend the patch commit",
        "\nAfter fixing the build, resume with:",
        "  cve-corrector --continue",
    ]
    _print_banner("BUILD FAILED - Manual fix required", workspace_path, body)


def print_manual_instructions(workspace_path: Path, recipe: str,
                              hashes: list, series: list) -> None:
    """Print instructions for manual patching mode.

    Args:
        workspace_path: Path to devtool workspace source directory
        recipe: Recipe name being patched
        hashes: List of upstream fix commit hashes
        series: List of series dicts — an ordered set of commits that must
            all be applied, from a pull request or from repeated
            ``--fix-url``
    """
    body = ["\nApply your patches manually:", f"  cd {workspace_path}"]
    if hashes:
        body.append("\nUpstream fix commit(s):")
        for h in hashes:
            body.append(f"  git cherry-pick {h[:12]}")
    if series:
        body.append(f"\nDependent commit series available ({len(series)} series)")
    body.append("\nUseful commands:")
    body.append(f"  devtool build {recipe}        # Test the build")
    body.append("  git log --oneline             # View commit history")
    body.append("  git diff HEAD~1               # View last change")
    body.append("\nWhen ready, continue with:")
    body.append("  cve-corrector --continue")
    _print_banner("MANUAL MODE - Environment ready for manual patching", workspace_path, body)

# Copyright (C) 2026 Ericsson AB
# SPDX-License-Identifier: MIT
"""Agent installation verification and setup for cve_agent.

Checks that required kiro-cli agents are installed (symlinked into
~/.kiro/agents/) and offers to install them if missing.
"""
import json
import os
import shutil
import sys
from pathlib import Path

from shared.exit_codes import EXIT_AGENT_ERROR
from shared.paths import user_data_dir

# Agents required by cve_agent, defined in this package's .kiro/agents/
REQUIRED_AGENTS = ("yocto-cve-backport", "yocto-cve-backport-interactive")

# Source directory containing agent JSON definitions
# Prefer the project root .kiro/agents/ (editable install), fall back to packaged
_PROJECT_AGENT_DIR = Path(__file__).resolve().parent.parent / ".kiro" / "agents"
_PACKAGED_AGENT_DIR = Path(__file__).resolve().parent / "agents"
AGENT_SOURCE_DIR = _PROJECT_AGENT_DIR if _PROJECT_AGENT_DIR.is_dir() else _PACKAGED_AGENT_DIR

# Global kiro-cli agent directory
KIRO_AGENTS_DIR = Path.home() / ".kiro" / "agents"

# Packaged copy of the agent prompt, shipped alongside this module.
PACKAGED_AGENT_INSTRUCTIONS = Path(__file__).resolve().parent / "AGENT_INSTRUCTIONS.md"

# Stable, package-location-independent copy of the agent prompt. The prompt
# copy the installed kiro agents reference (KIRO_PROMPT_RELPATH) is made from
# this file (not from PACKAGED_AGENT_INSTRUCTIONS), and resolve_agent_instructions()
# prefers it, so both keep working across editable-install moves, reinstalls
# into a different venv/site-packages path, or package upgrades/uninstalls.
#
# Deliberately uses user_data_dir() rather than data_dir(): its content feeds
# ~/.kiro/agents/, a machine-global config shared by
# every kiro-cli invocation on the host, not just this process's. data_dir()
# honors CVE_TOOLS_DATA_DIR, which CI/benchmark runs point at a throwaway
# per-run temp directory (see tests/benchmark/run_benchmark.sh) to isolate
# that run's own artifacts -- if STABLE_AGENT_INSTRUCTIONS followed it, every
# such run would repoint the global agent JSONs at its own temp dir, leaving
# a dangling file:// URI (Error: File URI not found: ...) for any other
# kiro-cli invocation on the host once that temp dir is gone or was never
# reachable in the first place.
STABLE_AGENT_INSTRUCTIONS = user_data_dir() / "AGENT_INSTRUCTIONS.md"

# Where the installed agents' prompt lives, relative to KIRO_AGENTS_DIR.
# kiro-cli's V3 engine rejects absolute file:// prompt URIs ("Absolute file://
# URIs are not allowed in agent prompts") and does not follow a relative one
# that escapes the agent directory, falling back to the "default" agent and
# so dropping this agent's permissions. Both engines resolve a relative URI
# against the agent JSON's own directory, so the installer places a copy of
# the stable prompt in a subdirectory there (subdirectories are not scanned
# for agent definitions) and references it relatively.
KIRO_PROMPT_RELPATH = "yocto-security-tools/AGENT_INSTRUCTIONS.md"
KIRO_PROMPT_URI = f"file://{KIRO_PROMPT_RELPATH}"


def _atomic_write(path: Path, content: str) -> None:
    """Write ``content`` to ``path`` via a temp sibling and ``os.replace()``."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + '.tmp')
    tmp_path.write_text(content, encoding='utf-8')
    os.replace(tmp_path, path)


def sync_agent_instructions() -> Path:
    """Write the kiro-preamble + packaged AGENT_INSTRUCTIONS.md to the
    stable user_data_dir() path.

    The kiro agent JSON's ``prompt`` field points at this stable copy rather
    than at the package's own copy, so the prompt keeps resolving correctly
    even if the project/package is later moved, reinstalled into a different
    environment, or upgraded — none of which change the XDG data directory.

    AGENT_INSTRUCTIONS.md itself is shared verbatim across AI backends and
    intentionally avoids naming concrete tools (kiro-cli and Claude Code
    expose different tool names). Because kiro-cli's ``prompt: file://...``
    field is a static file reference with no runtime templating, the
    kiro-specific tool-name mapping (:meth:`cve_agent.kiro_backend.KiroBackend.
    tool_preamble`) is prepended here at sync time — mirroring how
    :class:`cve_agent.claude_backend.ClaudeBackend` prepends its own
    preamble in Python via ``--append-system-prompt``.

    Always overwrites the destination so upgrades to the packaged file
    propagate on the next install. Writes to a temporary sibling file and
    ``os.replace()``s it into place (same pattern as ``shared/json_cache.py``)
    so a crash mid-copy can never leave a truncated/corrupt stable copy.

    Returns:
        Path to the synced, stable copy.

    Raises:
        FileNotFoundError: If the packaged AGENT_INSTRUCTIONS.md is missing.
    """
    if not PACKAGED_AGENT_INSTRUCTIONS.is_file():
        raise FileNotFoundError(
            f"Packaged agent instructions not found: {PACKAGED_AGENT_INSTRUCTIONS}")
    from .kiro_backend import KiroBackend
    content = (KiroBackend().tool_preamble()
              + PACKAGED_AGENT_INSTRUCTIONS.read_text(encoding='utf-8'))
    _atomic_write(STABLE_AGENT_INSTRUCTIONS, content)
    return STABLE_AGENT_INSTRUCTIONS


def _prompt_file_path(agent_json: Path) -> tuple[bool, Path | None]:
    """Extract the local filesystem path from an agent JSON's file:// prompt URI.

    Uses the same simple prefix-stripping convention as ``install_agents()``
    (not ``urllib.parse.urlparse``, which misparses relative ``file://``
    URIs by treating the first path segment as a netloc).

    Returns:
        A ``(readable, path)`` tuple. ``readable`` is False if the JSON
        could not be parsed at all (malformed/unreadable file). ``path`` is
        the file:// prompt's Path if present, else None (valid JSON with no
        file:// prompt, or unreadable JSON).
    """
    try:
        data = json.loads(agent_json.read_text(encoding='utf-8'))
    except (json.JSONDecodeError, OSError):
        return False, None
    prompt = data.get('prompt', '')
    if not isinstance(prompt, str) or not prompt.startswith('file://'):
        return True, None
    return True, Path(prompt[len('file://'):])


def _is_stale_install(agent_json: Path) -> bool:
    """Check whether an installed agent JSON is stale and should be reinstalled.

    An install is considered stale if:
      - the JSON file is malformed/unreadable (fail closed — reinstall
        rather than silently keep a broken config),
      - its ``prompt`` is an absolute ``file://`` URI, which kiro-cli's V3
        engine rejects (older installs of this tool wrote one), or
      - its ``prompt`` is :data:`KIRO_PROMPT_URI` but the prompt copy next
        to it is missing.

    Other relative prompt paths are not ones this tool produced; leave them
    alone rather than risk false positives.
    """
    readable, prompt_path = _prompt_file_path(agent_json)
    if not readable:
        return True
    if prompt_path is None:
        return False
    if prompt_path.is_absolute():
        return True
    if str(prompt_path) == KIRO_PROMPT_RELPATH:
        return not (agent_json.parent / prompt_path).is_file()
    return False


def get_missing_agents() -> list[str]:
    """Return list of required agents not installed in ~/.kiro/agents/.

    An agent counts as missing if its JSON config file is absent or stale
    (see :func:`_is_stale_install`).

    Returns:
        List of agent names whose JSON configs are missing or stale in the
        global kiro-cli agents directory.
    """
    missing = []
    for name in REQUIRED_AGENTS:
        target = KIRO_AGENTS_DIR / f"{name}.json"
        if not target.exists() or _is_stale_install(target):
            missing.append(name)
    return missing


def verify_agents_installed() -> bool:
    """Check if all required agents are installed.

    Returns:
        True if all agents are present, False otherwise.
    """
    return len(get_missing_agents()) == 0


def install_agents(missing: list[str], quiet: bool = False) -> bool:
    """Install (overwrite) agents by copying into ~/.kiro/agents/ with resolved paths.

    Copies agent JSON files (rather than symlinking) so that a ``file://``
    prompt can be rewritten to :data:`KIRO_PROMPT_URI`, which both kiro-cli
    engines resolve regardless of working directory. The prompt file there is
    a copy of the stable user_data_dir() prompt (synced from the packaged
    file here), not the package's own copy, so it survives
    moves/reinstalls/upgrades.

    Always overwrites the destination JSONs so packaged config changes (e.g.
    ``execute_bash.allowedCommands``) propagate on every install.

    Args:
        missing: List of agent names to install.
        quiet: When True, suppress the per-agent "Installed:" lines (used for
            the routine refresh of already-present agents).

    Returns:
        True if all agents were installed successfully.
    """
    try:
        stable = sync_agent_instructions()
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return False

    KIRO_AGENTS_DIR.mkdir(parents=True, exist_ok=True)
    prompt_copy = KIRO_AGENTS_DIR / KIRO_PROMPT_RELPATH
    _atomic_write(prompt_copy, stable.read_text(encoding='utf-8'))

    for name in missing:
        source = AGENT_SOURCE_DIR / f"{name}.json"
        target = KIRO_AGENTS_DIR / f"{name}.json"

        if not source.exists():
            print(f"Error: Agent source not found: {source}", file=sys.stderr)
            return False

        # Point file:// prompts at the copy next to the installed JSON
        data = json.loads(source.read_text(encoding='utf-8'))
        rewritten = data.get('prompt', '').startswith('file://')
        if rewritten:
            data['prompt'] = KIRO_PROMPT_URI

        # Remove stale symlink/file before writing
        if target.exists() or target.is_symlink():
            target.unlink()

        target.write_text(json.dumps(data, indent=2) + '\n', encoding='utf-8')
        if not quiet:
            print(f"  Installed: {name}"
                  + (f" (prompt -> {prompt_copy})" if rewritten else ""))

    return True


def check_kiro_cli() -> bool:
    """Verify kiro-cli is available on PATH.

    Returns:
        True if kiro-cli is found.
    """
    return shutil.which("kiro-cli") is not None


def ensure_agents(interactive: bool = True) -> None:
    """Verify agent prerequisites and install if user approves.

    Checks for kiro-cli availability and required agent configs.
    In interactive mode, prompts the user before installing.
    Exits with error if prerequisites cannot be met.

    Always re-syncs the stable AGENT_INSTRUCTIONS.md copy (user_data_dir()) from
    the packaged file AND overwrites the installed agent JSONs from the
    packaged sources, even if they are already present — so content upgrades
    to the instructions or the agent configs (e.g. new
    ``execute_bash.allowedCommands``) propagate on every run, not just on
    first install. Already-present agents are refreshed quietly; genuinely
    missing agents still trigger the informative (and, when interactive,
    consented) install path.

    Args:
        interactive: If True, prompt user for approval before installing.
    """
    if not check_kiro_cli():
        print(
            "Error: kiro-cli not found on PATH.\n"
            "Install it from: https://kiro.dev/docs/install",
            file=sys.stderr,
        )
        sys.exit(EXIT_AGENT_ERROR)

    try:
        sync_agent_instructions()
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(EXIT_AGENT_ERROR)

    missing = get_missing_agents()
    present = [name for name in REQUIRED_AGENTS if name not in missing]

    # Refresh already-installed agents in place so packaged config changes
    # propagate every run (mirrors sync_agent_instructions()). Quiet, since
    # it's a routine overwrite, not a first-time install.
    if present and not install_agents(present, quiet=True):
        print("Error: Failed to refresh installed agents.", file=sys.stderr)
        sys.exit(EXIT_AGENT_ERROR)

    if not missing:
        return

    print(f"\n⚠️  Missing required kiro-cli agents: {', '.join(missing)}")
    print(f"   Source: {AGENT_SOURCE_DIR}")
    print(f"   Target: {KIRO_AGENTS_DIR}\n")

    if interactive:
        response = input("Install missing agents now? [Y/n]: ").strip().lower()
        if response in ("n", "no"):
            print(
                "Agents not installed. Run the setup script manually:\n"
                "  python -m cve_agent.setup",
                file=sys.stderr,
            )
            sys.exit(EXIT_AGENT_ERROR)

    if install_agents(missing):
        print("✓ All required agents installed.\n")
    else:
        print("Error: Failed to install agents.", file=sys.stderr)
        sys.exit(EXIT_AGENT_ERROR)

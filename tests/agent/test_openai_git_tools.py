# Copyright (C) 2026 Ericsson AB
# SPDX-License-Identifier: MIT
"""Security and behavior tests for the native typed Git runtime."""
import os
import stat
import subprocess
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from cve_agent.git import install_scope_hook, remove_scope_hook
from cve_agent.openai_deadline import SessionDeadline
from cve_agent.openai_git_tools import (
    GIT_TOOL_CONTRACTS,
    MAX_COMMIT_MESSAGE_BYTES,
    MAX_GIT_MESSAGE_BYTES,
    NATIVE_TOOL_CONTRACTS,
    GitCommandExecutor,
    GitToolLimits,
    GitToolRuntime,
    build_cherry_pick_message,
    build_typed_commit_message,
    native_openai_tool_schemas,
)
from cve_agent.openai_tools import TOOL_CONTRACTS


def _git(repo: Path, *args: str, check: bool = True,
         input_text: str | None = None) -> subprocess.CompletedProcess:
    result = subprocess.run(
        ["git", *args],
        cwd=repo,
        input=input_text,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        env={
            **os.environ,
            "GIT_EDITOR": "true",
            "GIT_TERMINAL_PROMPT": "0",
        },
    )
    if check and result.returncode != 0:
        raise AssertionError(
            f"git {' '.join(args)} failed: {result.stderr or result.stdout}")
    return result


def _commit(repo: Path, message: str) -> str:
    _git(repo, "commit", "-m", message)
    return _git(repo, "rev-parse", "HEAD").stdout.strip()


@pytest.fixture
def repository(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.name", "CVE Test")
    _git(repo, "config", "user.email", "cve@example.com")
    (repo / "a.c").write_text("base\n", encoding="utf-8")
    (repo / "b.c").write_text("base b\n", encoding="utf-8")
    _git(repo, "add", "--", "a.c", "b.c")
    base = _commit(repo, "base subject\n\nbase body")
    branch = _git(repo, "branch", "--show-current").stdout.strip()
    return repo, base, branch


def _runtime(repo: Path, allowed: set[str], **kwargs) -> GitToolRuntime:
    return GitToolRuntime(
        repo,
        allowed,
        model="gpt-test",
        timeout_seconds=30,
        **kwargs,
    )


def _make_source_commit(repo: Path, branch: str, path: str = "a.c",
                        content: str = "upstream\n",
                        message: str = "upstream subject\n\nupstream body") -> str:
    _git(repo, "checkout", "-q", "-b", "source")
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    _git(repo, "add", "--", path)
    commit = _commit(repo, message)
    _git(repo, "checkout", "-q", branch)
    return commit


def test_contracts_and_schemas_share_one_closed_registry():
    schemas = {
        item["function"]["name"]: item["function"]["parameters"]
        for item in native_openai_tool_schemas()
    }
    assert set(NATIVE_TOOL_CONTRACTS) == set(TOOL_CONTRACTS) | set(GIT_TOOL_CONTRACTS)
    assert set(schemas) == set(NATIVE_TOOL_CONTRACTS)
    for parameters in schemas.values():
        assert parameters["additionalProperties"] is False
    assert schemas["git_commit"]["required"] == ["paths", "message"]
    assert schemas["git_amend"]["properties"]["message_mode"]["enum"] == [
        "no_edit", "replace"]


def test_no_generic_command_or_unsafe_git_input_fields():
    forbidden = {
        "argv", "command", "commands", "config", "environment", "executable",
        "flags", "hook", "options", "pathspec", "shell", "subcommand",
    }
    assert not ({"git", "run_git", "run_process", "execute_bash"}
                & set(GIT_TOOL_CONTRACTS))
    for contract in GIT_TOOL_CONTRACTS.values():
        assert not (set(contract.fields) & forbidden)


def test_status_is_parsed_for_clean_modified_staged_untracked_and_deleted(repository):
    repo, _, _ = repository
    runtime = _runtime(repo, {"a.c", "b.c", "new.c"})
    clean = runtime.dispatch("git_status", {})
    assert clean.success
    assert clean.payload["staged"] == []
    assert clean.payload["unstaged"] == []

    (repo / "a.c").write_text("modified\n", encoding="utf-8")
    (repo / "new.c").write_text("new\n", encoding="utf-8")
    (repo / "b.c").unlink()
    _git(repo, "add", "--", "a.c")
    status = runtime.dispatch("git_status", {})
    assert status.success
    assert status.payload["staged"] == ["a.c"]
    assert status.payload["untracked"] == ["new.c"]
    assert "b.c" in status.payload["unstaged"]
    assert status.payload["deleted"] == ["b.c"]
    assert status.payload["branch"]["head"]


def test_status_summarizes_more_than_model_path_limit(repository):
    repo, _, _ = repository
    for index in range(300):
        (repo / f"cache-{index:03}.tmp").write_text("generated\n", encoding="utf-8")
    runtime = _runtime(repo, {"a.c"})

    status = runtime.dispatch("git_status", {})

    assert status.success
    assert status.payload["path_counts"]["untracked"] == 300
    assert len(status.payload["untracked"]) == 256
    assert status.payload["paths_truncated"] is True


def test_status_and_unmerged_files_parse_conflict(repository):
    repo, _, branch = repository
    source = _make_source_commit(repo, branch)
    (repo / "a.c").write_text("stable\n", encoding="utf-8")
    _git(repo, "add", "--", "a.c")
    _commit(repo, "stable change")
    runtime = _runtime(repo, {"a.c"})
    started = runtime.dispatch("git_cherry_pick_start", {"revision": source})
    assert started.success and started.payload["conflicted"] is True

    status = runtime.dispatch("git_status", {})
    assert status.payload["conflicted"] == ["a.c"]
    assert status.payload["operations"]["cherry_pick"] is True
    unmerged = runtime.dispatch("git_unmerged_files", {})
    assert unmerged.success
    assert unmerged.payload["files"][0]["path"] == "a.c"
    assert {item["stage"] for item in unmerged.payload["files"][0]["stages"]} == {1, 2, 3}


@pytest.mark.parametrize(
    ("marker", "key", "is_directory"),
    [
        ("CHERRY_PICK_HEAD", "cherry_pick", False),
        ("MERGE_HEAD", "merge", False),
        ("rebase-merge", "rebase", True),
        ("REVERT_HEAD", "revert", False),
    ],
)
def test_all_operation_markers_are_reported(repository, marker, key, is_directory):
    repo, _, _ = repository
    runtime = _runtime(repo, {"a.c"})
    target = repo / ".git" / marker
    if is_directory:
        target.mkdir()
    else:
        target.write_text("marker\n", encoding="utf-8")
    status = runtime.dispatch("git_status", {})
    assert status.payload["operations"][key] is True


@pytest.mark.parametrize(
    "revision",
    ["", "-HEAD", "HEAD\nmain", "HEAD\x00main", "a" * 257, "HEAD main"],
)
def test_revision_validator_rejects_unsafe_tokens(repository, revision):
    repo, _, _ = repository
    runtime = _runtime(repo, {"a.c"})
    result = runtime.dispatch("git_show", {"revision": revision})
    assert not result.success
    assert result.error_kind in {"validation", "policy"}
    assert runtime.mutation_generation == 0


def test_revision_must_resolve_to_commit_not_blob(repository):
    repo, _, _ = repository
    blob = _git(repo, "hash-object", "-w", "--stdin", input_text="blob\n").stdout.strip()
    runtime = _runtime(repo, {"a.c"})
    result = runtime.dispatch("git_show", {"revision": blob})
    assert not result.success
    assert result.error_kind == "policy"


def test_replace_refs_cannot_substitute_inspected_commit(repository):
    repo, base, _ = repository
    tree = _git(repo, "show", "-s", "--format=%T", base).stdout.strip()
    replacement = _git(
        repo, "commit-tree", tree, input_text="replacement subject\n").stdout.strip()
    _git(repo, "replace", base, replacement)
    runtime = _runtime(repo, {"a.c"})
    result = runtime.dispatch("git_show", {"revision": base})
    assert result.success
    assert result.payload["message"].startswith("base subject")
    assert "replacement subject" not in result.payload["message"]


def test_diff_show_and_log_are_bounded_and_structured(repository):
    repo, base, _ = repository
    (repo / "a.c").write_text("changed\n", encoding="utf-8")
    runtime = _runtime(repo, {"a.c"})
    working = runtime.dispatch("git_diff", {"mode": "working", "paths": ["a.c"]})
    assert working.success and "+changed" in working.payload["diff"]
    shown = runtime.dispatch("git_show", {"revision": base, "paths": ["a.c"]})
    assert shown.success
    assert shown.payload["commit"] == base
    assert shown.payload["message"].startswith("base subject")
    logged = runtime.dispatch("git_log", {"count": 1, "path": "a.c"})
    assert logged.success
    assert len(logged.payload["entries"]) == 1
    assert logged.payload["entries"][0]["commit"] == base


def test_revision_range_is_resolved_to_immutable_commits(repository):
    repo, base, _ = repository
    (repo / "a.c").write_text("next\n", encoding="utf-8")
    _git(repo, "add", "--", "a.c")
    head = _commit(repo, "next")
    runtime = _runtime(repo, {"a.c"})
    result = runtime.dispatch(
        "git_diff", {"mode": "revision", "revision": f"{base}..{head}"})
    assert result.success
    assert result.payload["revision"] == f"{base}..{head}"


def test_external_diff_textconv_pager_alias_and_credentials_do_not_execute(repository):
    repo, _, _ = repository
    marker = repo / "external-ran"
    helper = repo / "evil-helper"
    helper.write_text(f"#!/bin/sh\ntouch {marker}\ncat\n", encoding="utf-8")
    helper.chmod(0o755)
    (repo / ".gitattributes").write_text("*.c diff=evil\n", encoding="utf-8")
    _git(repo, "config", "diff.evil.command", str(helper))
    _git(repo, "config", "diff.evil.textconv", str(helper))
    _git(repo, "config", "core.pager", str(helper))
    _git(repo, "config", "alias.log", f"!{helper}")
    _git(repo, "config", "credential.helper", f"!{helper}")
    (repo / "a.c").write_text("changed\n", encoding="utf-8")
    runtime = _runtime(repo, {"a.c"})
    assert runtime.dispatch("git_diff", {"mode": "working"}).success
    assert runtime.dispatch("git_log", {"count": 1}).success
    assert not marker.exists()


def test_subprocess_argv_and_environment_are_fixed_and_filtered(repository):
    repo, _, _ = repository
    real_popen = subprocess.Popen
    calls = []

    def recording_popen(*args, **kwargs):
        calls.append((args, kwargs))
        return real_popen(*args, **kwargs)

    with patch.dict(os.environ, {
        "OPENAI_API_KEY": "model-secret",
        "GITHUB_TOKEN": "github-secret",
        "AWS_SECRET_ACCESS_KEY": "aws-secret",
        "GIT_SSH": "/tmp/secret-ssh",
        "GIT_SSH_COMMAND": "ssh -i /tmp/secret-key",
        "SSH_AUTH_SOCK": "/tmp/secret-agent",
        "HTTP_PROXY": "http://user:secret@proxy.example",
        "https_proxy": "http://user:secret@proxy.example",
        "LC_MESSAGES": "host-locale",
        "PATH": os.environ["PATH"],
        "HOME": os.environ.get("HOME", "/tmp"),
    }, clear=True), patch(
        "cve_agent.openai_git_tools.subprocess.Popen",
        side_effect=recording_popen,
    ):
        runtime = _runtime(repo, {"a.c"})
        assert runtime.dispatch("git_status", {}).success
        (repo / "a.c").write_text("committed safely\n", encoding="utf-8")
        assert runtime.dispatch("git_commit", {
            "paths": ["a.c"], "message": "safe commit"}).success

    assert calls
    for args, kwargs in calls:
        command = args[0]
        assert command[:2] == ["git", "--no-pager"]
        assert kwargs["shell"] is False
        assert kwargs["cwd"] == repo.resolve()
        environment = kwargs["env"]
        assert "OPENAI_API_KEY" not in environment
        assert "GITHUB_TOKEN" not in environment
        assert "AWS_SECRET_ACCESS_KEY" not in environment
        assert "GIT_SSH" not in environment
        assert "GIT_SSH_COMMAND" not in environment
        assert "SSH_AUTH_SOCK" not in environment
        assert "HTTP_PROXY" not in environment
        assert "https_proxy" not in environment
        assert "LC_MESSAGES" not in environment
        assert environment["LC_ALL"] == "C"
        assert environment["GIT_TERMINAL_PROMPT"] == "0"
        assert environment["GIT_LITERAL_PATHSPECS"] == "1"
        assert environment["GIT_NO_REPLACE_OBJECTS"] == "1"
        assert environment["GIT_CONFIG_GLOBAL"] == os.devnull
    configured = [kwargs["env"] for _, kwargs in calls if "GIT_CONFIG_COUNT" in kwargs["env"]]
    assert configured
    for environment in configured:
        assert environment["GIT_CONFIG_COUNT"] == "3"
        assert environment["GIT_CONFIG_KEY_0"] == "commit.gpgSign"
        assert environment["GIT_CONFIG_VALUE_0"] == "false"
        assert environment["GIT_CONFIG_KEY_1"] == "core.fsmonitor"
        assert environment["GIT_CONFIG_VALUE_1"] == "false"
        assert environment["GIT_CONFIG_KEY_2"] == "core.hooksPath"
        assert environment["GIT_CONFIG_VALUE_2"] == str(repo / ".git" / "hooks")
    commit_commands = [args[0] for args, _ in calls if args[0][2:3] == ["commit"]]
    assert len(commit_commands) == 1
    assert commit_commands[0][2:4] == ["commit", "--only"]
    assert commit_commands[0][-2:] == ["--", "a.c"]
    assert not ({"-c", "--config-env", "--no-verify"} & set(commit_commands[0]))


def test_workspace_path_entry_cannot_replace_git_executable(repository):
    repo, _, _ = repository
    marker = repo / "fake-git-ran"
    fake_git = repo / "git"
    fake_git.write_text(f"#!/bin/sh\ntouch {marker}\n", encoding="utf-8")
    fake_git.chmod(0o755)
    with patch.dict(
        os.environ,
        {"PATH": f"{repo}{os.pathsep}{os.environ['PATH']}"},
        clear=False,
    ):
        runtime = _runtime(repo, {"a.c"})
        assert runtime.dispatch("git_status", {}).success
    assert not marker.exists()


@pytest.mark.parametrize(
    "path",
    ["space name.c", "-leading.c", "semi;colon.c", "unicodé.c", "line\nbreak.c"],
)
def test_exact_staging_handles_weird_filenames(repository, path):
    repo, _, _ = repository
    target = repo / path
    target.write_text("one\n", encoding="utf-8")
    _git(repo, "add", "--", path)
    _commit(repo, f"add {path}")
    target.write_text("two\n", encoding="utf-8")
    runtime = _runtime(repo, {path})
    result = runtime.dispatch("git_stage", {"paths": [path]})
    assert result.success
    staged = _git(repo, "diff", "--cached", "--name-only", "-z").stdout
    assert staged == f"{path}\x00"


@pytest.mark.parametrize(
    "path",
    ["*.c", "a?.c", "[ab].c", ":(top)a.c", ":!a.c", "src"],
)
def test_pathspec_magic_globs_and_directory_staging_are_rejected(repository, path):
    repo, _, _ = repository
    if path == "src":
        (repo / "src").mkdir()
    runtime = _runtime(repo, {path})
    result = runtime.dispatch("git_stage", {"paths": [path]})
    assert not result.success
    assert result.error_kind == "policy"


def test_duplicate_and_unauthorized_staging_are_rejected(repository):
    repo, _, _ = repository
    runtime = _runtime(repo, {"a.c"})
    duplicate = runtime.dispatch("git_stage", {"paths": ["a.c", "./a.c"]})
    unauthorized = runtime.dispatch("git_stage", {"paths": ["b.c"]})
    assert not duplicate.success and duplicate.error_kind == "policy"
    assert not unauthorized.success and unauthorized.error_kind == "policy"


def test_stage_unstage_remove_and_generation(repository):
    repo, _, _ = repository
    (repo / "a.c").write_text("changed\n", encoding="utf-8")
    runtime = _runtime(repo, {"a.c", "b.c"})
    assert runtime.mutation_generation == 0
    staged = runtime.dispatch("git_stage", {"paths": ["a.c"]})
    assert staged.success and staged.audit.generation == 0
    unstaged = runtime.dispatch("git_unstage", {"paths": ["a.c"]})
    assert unstaged.success and unstaged.audit.generation == 0
    removed = runtime.dispatch("git_remove", {"paths": ["b.c"]})
    assert removed.success and removed.audit.generation == 1
    failed = runtime.dispatch("git_stage", {"paths": ["missing.c"]})
    assert not failed.success and failed.audit.generation == 1


def test_remove_stages_a_tracked_file_already_deleted_from_worktree(repository):
    repo, _, _ = repository
    (repo / "a.c").unlink()
    runtime = _runtime(repo, {"a.c"})
    result = runtime.dispatch("git_remove", {"paths": ["a.c"]})
    assert result.success
    assert _git(repo, "diff", "--cached", "--name-only").stdout.strip() == "a.c"


def test_stage_reauthorizes_after_race(repository):
    repo, _, _ = repository

    def race(tool, path):
        if tool == "git_stage":
            path.unlink()
            path.symlink_to(repo / "b.c")

    runtime = _runtime(repo, {"a.c"}, before_operation=race)
    result = runtime.dispatch("git_stage", {"paths": ["a.c"]})
    assert not result.success and result.error_kind == "policy"
    assert runtime.mutation_generation == 0


def test_followup_commit_stages_only_named_paths_and_adds_trusted_provenance(
        repository):
    repo, before, _ = repository
    (repo / "a.c").write_text("follow-up\n", encoding="utf-8")
    runtime = _runtime(repo, {"a.c"})
    result = runtime.dispatch("git_commit", {
        "paths": ["a.c"],
        "message": "repair build metadata\n\nKeep the stable layout.",
    })
    assert result.success and result.mutated
    assert result.payload["amended"] is False
    assert result.payload["changed_paths"] == ["a.c"]
    assert result.audit.generation == 0
    assert _git(repo, "rev-parse", "HEAD").stdout.strip() != before
    assert _git(repo, "status", "--porcelain").stdout == ""
    message = _git(repo, "log", "-1", "--format=%B").stdout
    assert message.startswith("repair build metadata\n\nKeep the stable layout.")
    assert message.count("AI-Generated: yocto-security-tools:gpt-test") == 1


def test_amend_no_edit_marks_an_unmarked_commit_and_keeps_its_message(repository):
    repo, _, _ = repository
    (repo / "a.c").write_text("picked\n", encoding="utf-8")
    _git(repo, "add", "--", "a.c")
    before = _commit(repo, "picked fix\n\nUpstream-Status: Backport [x]")
    (repo / "a.c").write_text("amended\n", encoding="utf-8")
    runtime = _runtime(repo, {"a.c"})
    result = runtime.dispatch("git_amend", {
        "paths": ["a.c"], "message_mode": "no_edit"})
    assert result.success and result.mutated
    assert result.payload["amended"] is True
    assert result.audit.generation == 0
    assert _git(repo, "rev-parse", "HEAD").stdout.strip() != before
    assert _git(repo, "log", "-1", "--format=%B").stdout.rstrip("\n") == (
        "picked fix\n\nUpstream-Status: Backport [x]\n\n"
        "AI-Generated: yocto-security-tools:gpt-test")
    assert _git(repo, "show", "HEAD:a.c").stdout == "amended\n"


def test_amend_no_edit_keeps_one_trailer_on_a_marked_commit(repository):
    repo, _, _ = repository
    (repo / "a.c").write_text("picked\n", encoding="utf-8")
    _git(repo, "add", "--", "a.c")
    _commit(repo, "picked fix\n\nAI-Generated: yocto-security-tools:gpt-test")
    original_message = _git(repo, "log", "-1", "--format=%B").stdout
    (repo / "a.c").write_text("amended\n", encoding="utf-8")
    runtime = _runtime(repo, {"a.c"})
    assert runtime.dispatch("git_amend", {
        "paths": ["a.c"], "message_mode": "no_edit"}).success
    assert _git(repo, "log", "-1", "--format=%B").stdout == original_message


def test_amend_replacement_message_is_bounded_and_has_trusted_provenance(repository):
    repo, _, _ = repository
    (repo / "a.c").write_text("picked\n", encoding="utf-8")
    _git(repo, "add", "--", "a.c")
    _commit(repo, "picked fix")
    (repo / "a.c").write_text("amended replacement\n", encoding="utf-8")
    runtime = _runtime(repo, {"a.c"})
    result = runtime.dispatch("git_amend", {
        "paths": ["a.c"],
        "message_mode": "replace",
        "message": "replacement subject\n\nAI-Generated: yocto-security-tools:spoofed",
    })
    assert result.success
    message = _git(repo, "log", "-1", "--format=%B").stdout
    assert message.startswith("replacement subject")
    assert message.count("AI-Generated: yocto-security-tools:") == 1
    assert "AI-Generated: yocto-security-tools:gpt-test" in message


def test_amend_preflights_existing_commit_scope_before_staging(repository):
    repo, before, _ = repository
    (repo / "a.c").write_text("attempted amend\n", encoding="utf-8")
    runtime = _runtime(repo, {"a.c"})
    result = runtime.dispatch("git_amend", {
        "paths": ["a.c"], "message_mode": "no_edit"})
    assert not result.success and result.error_kind == "policy"
    assert result.payload["rejected_paths"] == ["b.c"]
    assert _git(repo, "rev-parse", "HEAD").stdout.strip() == before
    assert _git(repo, "diff", "--cached", "--name-only").stdout == ""


def test_amend_rejects_head_changed_outside_typed_runtime(repository):
    repo, _, _ = repository
    (repo / "a.c").write_text("selected\n", encoding="utf-8")
    _git(repo, "add", "--", "a.c")
    _commit(repo, "selected")
    runtime = _runtime(repo, {"a.c"})
    (repo / "a.c").write_text("external commit\n", encoding="utf-8")
    _git(repo, "add", "--", "a.c")
    external = _commit(repo, "external")
    (repo / "a.c").write_text("attempted amend\n", encoding="utf-8")
    result = runtime.dispatch("git_amend", {
        "paths": ["a.c"], "message_mode": "no_edit"})
    assert not result.success and result.error_kind == "policy"
    assert "outside a typed trusted Git operation" in result.payload["error"]
    assert _git(repo, "rev-parse", "HEAD").stdout.strip() == external
    assert _git(repo, "diff", "--cached", "--name-only").stdout == ""


@pytest.mark.parametrize(
    "arguments",
    [
        {"paths": ["a.c"], "message_mode": "replace"},
        {"paths": ["a.c"], "message_mode": "no_edit", "message": "unexpected"},
    ],
)
def test_amend_message_modes_fail_before_staging(repository, arguments):
    repo, before, _ = repository
    (repo / "a.c").write_text("changed\n", encoding="utf-8")
    runtime = _runtime(repo, {"a.c"})
    result = runtime.dispatch("git_amend", arguments)
    assert not result.success and result.error_kind == "validation"
    assert _git(repo, "rev-parse", "HEAD").stdout.strip() == before
    assert _git(repo, "diff", "--cached", "--name-only").stdout == ""


@pytest.mark.parametrize("staged", [("b.c",), ("a.c", "b.c")])
def test_commit_rejects_unauthorized_and_mixed_staged_paths(repository, staged):
    repo, before, _ = repository
    (repo / "a.c").write_text("authorized\n", encoding="utf-8")
    (repo / "b.c").write_text("unauthorized\n", encoding="utf-8")
    _git(repo, "add", "--", *staged)
    runtime = _runtime(repo, {"a.c"})
    result = runtime.dispatch("git_commit", {
        "paths": ["a.c"], "message": "must be refused"})
    assert not result.success and result.error_kind == "policy"
    assert result.payload["rejected_paths"] == ["b.c"]
    assert _git(repo, "rev-parse", "HEAD").stdout.strip() == before
    assert _git(repo, "diff", "--cached", "--name-only").stdout.splitlines() == list(staged)


def test_commit_rejects_allowed_staged_path_not_named_by_operation(repository):
    repo, before, _ = repository
    (repo / "a.c").write_text("requested\n", encoding="utf-8")
    (repo / "b.c").write_text("pre-staged\n", encoding="utf-8")
    _git(repo, "add", "--", "b.c")
    runtime = _runtime(repo, {"a.c", "b.c"})
    result = runtime.dispatch("git_commit", {
        "paths": ["a.c"], "message": "only a"})
    assert not result.success and result.error_kind == "policy"
    assert result.payload["rejected_paths"] == ["b.c"]
    assert _git(repo, "rev-parse", "HEAD").stdout.strip() == before


def test_commit_rechecks_staged_scope_after_authorization_race(repository):
    repo, before, _ = repository
    (repo / "a.c").write_text("requested\n", encoding="utf-8")
    (repo / "outside.c").write_text("outside\n", encoding="utf-8")
    introduced = False

    def race(tool, path):
        nonlocal introduced
        if tool == "git_commit" and not introduced:
            introduced = True
            _git(repo, "add", "--", "outside.c")

    runtime = _runtime(repo, {"a.c"}, before_operation=race)
    result = runtime.dispatch("git_commit", {
        "paths": ["a.c"], "message": "race must be refused"})
    assert not result.success and result.error_kind == "policy"
    assert result.payload["rejected_paths"] == ["outside.c"]
    assert _git(repo, "rev-parse", "HEAD").stdout.strip() == before
    assert _git(repo, "diff", "--cached", "--name-only").stdout == "outside.c\n"


@pytest.mark.parametrize(
    ("tool", "arguments"),
    [
        ("git_commit", {"paths": ["a.c"], "message": "blocked"}),
        ("git_amend", {"paths": ["a.c"], "message_mode": "no_edit"}),
    ],
)
def test_commit_and_amend_refuse_unresolved_conflicts(repository, tool, arguments):
    repo, before, branch = repository
    source = _make_source_commit(repo, branch)
    (repo / "a.c").write_text("stable\n", encoding="utf-8")
    _git(repo, "add", "--", "a.c")
    before = _commit(repo, "stable")
    _git(repo, "cherry-pick", source, check=False)
    runtime = _runtime(repo, {"a.c"})
    result = runtime.dispatch(tool, arguments)
    assert not result.success and result.error_kind == "policy"
    assert _git(repo, "rev-parse", "HEAD").stdout.strip() == before
    assert (repo / ".git" / "CHERRY_PICK_HEAD").exists()


def test_failed_commit_keeps_index_and_worktree_recoverable(repository):
    repo, before, _ = repository
    hook = repo / ".git" / "hooks" / "pre-commit"
    hook.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    hook.chmod(0o755)
    (repo / "a.c").write_text("recoverable\n", encoding="utf-8")
    runtime = _runtime(repo, {"a.c"})
    result = runtime.dispatch("git_commit", {
        "paths": ["a.c"], "message": "hook rejects"})
    assert not result.success and result.error_kind == "operation"
    assert _git(repo, "rev-parse", "HEAD").stdout.strip() == before
    assert _git(repo, "diff", "--cached", "--name-only").stdout == "a.c\n"
    assert (repo / "a.c").read_text(encoding="utf-8") == "recoverable\n"
    assert not list((repo / ".git").glob(".cve-agent-commit-*"))


def test_missing_identity_is_controlled_and_does_not_read_global_config(
        repository, tmp_path):
    repo, before, _ = repository
    _git(repo, "config", "--unset", "user.name")
    _git(repo, "config", "--unset", "user.email")
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    (fake_home / ".gitconfig").write_text(
        "[user]\nname = Global User\nemail = global@example.com\n",
        encoding="utf-8",
    )
    (repo / "a.c").write_text("identity repair\n", encoding="utf-8")
    with patch.dict(os.environ, {
        "PATH": os.environ["PATH"], "HOME": str(fake_home)}, clear=True):
        runtime = _runtime(repo, {"a.c"})
        result = runtime.dispatch("git_commit", {
            "paths": ["a.c"], "message": "identity required"})
    assert not result.success and result.error_kind == "operation"
    assert "identity" in result.payload["error"].casefold()
    assert _git(repo, "rev-parse", "HEAD").stdout.strip() == before
    assert _git(repo, "diff", "--cached", "--name-only").stdout == "a.c\n"
    assert "Global User" in (fake_home / ".gitconfig").read_text(encoding="utf-8")


def test_explicit_committer_identity_authors_new_typed_commit(
        repository, tmp_path):
    repo, before, _ = repository
    _git(repo, "config", "--unset", "user.name")
    _git(repo, "config", "--unset", "user.email")
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    (fake_home / ".gitconfig").write_text(
        "[user]\nname = Wrong Global User\nemail = wrong@example.com\n",
        encoding="utf-8",
    )
    (repo / "a.c").write_text("identity supplied\n", encoding="utf-8")
    with patch.dict(os.environ, {
        "PATH": os.environ["PATH"],
        "HOME": str(fake_home),
        "GIT_COMMITTER_NAME": "Benchmark Operator",
        "GIT_COMMITTER_EMAIL": "operator@example.com",
    }, clear=True):
        runtime = _runtime(repo, {"a.c"})
        result = runtime.dispatch("git_commit", {
            "paths": ["a.c"], "message": "use explicit identity"})

    assert result.success
    assert _git(repo, "rev-parse", "HEAD").stdout.strip() != before
    identity = _git(
        repo, "show", "-s", "--format=%an <%ae>%n%cn <%ce>", "HEAD",
    ).stdout.splitlines()
    assert identity == [
        "Benchmark Operator <operator@example.com>",
        "Benchmark Operator <operator@example.com>",
    ]
    assert "Wrong Global User" in (
        fake_home / ".gitconfig").read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "message",
    ["subject\ttext", "subject\rbody", "subject\x00body", "subject\x7fbody",
     "x" * MAX_COMMIT_MESSAGE_BYTES],
)
def test_commit_messages_are_byte_bounded_and_reject_controls(repository, message):
    repo, before, _ = repository
    (repo / "a.c").write_text("changed\n", encoding="utf-8")
    runtime = _runtime(repo, {"a.c"})
    result = runtime.dispatch("git_commit", {
        "paths": ["a.c"], "message": message})
    assert not result.success and result.error_kind == "validation"
    assert _git(repo, "rev-parse", "HEAD").stdout.strip() == before
    assert _git(repo, "diff", "--cached", "--name-only").stdout == ""


def test_commit_message_and_config_strings_never_become_git_options(repository):
    repo, _, _ = repository
    (repo / "a.c").write_text("changed\n", encoding="utf-8")
    runtime = _runtime(repo, {"a.c"})
    original_run = runtime._executor.run
    commit_argv = []
    message_files = []

    def record(operation, argv, output_limit=None):
        if operation == "commit":
            commit_argv.append(list(argv))
            message_path = Path(argv[argv.index("--file") + 1])
            message_files.append(message_path.read_text(encoding="utf-8"))
        return original_run(operation, argv, output_limit)

    with patch.object(runtime._executor, "run", side_effect=record):
        committed = runtime.dispatch("git_commit", {
            "paths": ["a.c"], "message": "--no-verify\n\n-c core.hooksPath=/tmp"})
    rejected = runtime.dispatch("git_amend", {
        "paths": ["a.c"], "message_mode": "no_edit",
        "config": "core.hooksPath=/tmp"})
    assert committed.success
    assert not rejected.success and rejected.error_kind == "validation"
    assert commit_argv == [[
        "commit", "--only", "--file", commit_argv[0][3],
        "--cleanup=verbatim", "--", "a.c"]]
    assert "--no-verify" not in commit_argv[0]
    assert "-c" not in commit_argv[0]
    assert message_files[0].startswith("--no-verify\n\n-c core.hooksPath=/tmp")


def test_typed_commit_message_replaces_spoofed_native_provenance():
    message = build_typed_commit_message(
        "subject\n\n AI-Generated: yocto-security-tools:spoof\n\nbody", "trusted-model")
    assert message.startswith("subject\n\n\nbody")
    assert message.count("AI-Generated: yocto-security-tools:") == 1
    assert message.endswith("AI-Generated: yocto-security-tools:trusted-model\n")


def test_cherry_pick_starts_when_every_changed_path_is_allowed(repository):
    repo, _, branch = repository
    source = _make_source_commit(repo, branch)
    runtime = _runtime(repo, {"a.c"})
    result = runtime.dispatch("git_cherry_pick_start", {"revision": source})
    assert result.success
    assert result.payload["conflicted"] is False
    assert runtime.mutation_generation == 1
    message = _git(repo, "log", "-1", "--format=%B").stdout
    assert f"(cherry picked from commit {source})" in message


def test_cherry_pick_refuses_worktree_hardlink_before_mutation(
        repository, tmp_path):
    repo, base, branch = repository
    source = _make_source_commit(repo, branch)
    outside = tmp_path / "outside.c"
    outside.write_text("base\n", encoding="utf-8")
    (repo / "a.c").unlink()
    os.link(outside, repo / "a.c")
    runtime = _runtime(repo, {"a.c"})
    result = runtime.dispatch("git_cherry_pick_start", {"revision": source})
    assert not result.success and result.error_kind == "policy"
    assert result.payload["rejected_paths"] == ["a.c"]
    assert outside.read_text(encoding="utf-8") == "base\n"
    assert _git(repo, "rev-parse", "HEAD").stdout.strip() == base


def test_staged_moved_path_is_authorized_by_validated_conflict_alias(repository):
    repo, _, branch = repository
    _git(repo, "checkout", "-q", "-b", "upstream-layout")
    source_path = repo / "subprojects" / "component" / "a.c"
    source_path.parent.mkdir(parents=True)
    source_path.write_text("upstream fix\n", encoding="utf-8")
    _git(repo, "add", "--", "subprojects/component/a.c")
    source = _commit(repo, "monorepo fix")
    _git(repo, "checkout", "-q", branch)
    runtime = _runtime(repo, {"a.c"})
    runtime._handoff_conflicted_paths = {"a.c"}
    (repo / "a.c").write_text("stable-layout fix\n", encoding="utf-8")
    _git(repo, "add", "--", "a.c")
    (repo / ".git" / "CHERRY_PICK_HEAD").write_text(source + "\n", encoding="utf-8")

    assert runtime._validate_staged_scope() == ["a.c"]


def test_cherry_pick_start_refuses_preexisting_staged_content(repository):
    repo, base, branch = repository
    source = _make_source_commit(repo, branch)
    (repo / "b.c").write_text("pre-staged\n", encoding="utf-8")
    _git(repo, "add", "--", "b.c")
    runtime = _runtime(repo, {"a.c", "b.c"})
    result = runtime.dispatch("git_cherry_pick_start", {"revision": source})
    assert not result.success and result.error_kind == "policy"
    assert result.payload["staged"] == ["b.c"]
    assert _git(repo, "rev-parse", "HEAD").stdout.strip() == base


def test_cherry_pick_refuses_all_paths_if_one_is_out_of_scope(repository):
    repo, base, branch = repository
    _git(repo, "checkout", "-q", "-b", "source")
    (repo / "a.c").write_text("upstream a\n", encoding="utf-8")
    (repo / "b.c").write_text("upstream b\n", encoding="utf-8")
    _git(repo, "add", "--", "a.c", "b.c")
    source = _commit(repo, "two paths")
    _git(repo, "checkout", "-q", branch)
    runtime = _runtime(repo, {"a.c"})
    result = runtime.dispatch("git_cherry_pick_start", {"revision": source})
    assert not result.success and result.error_kind == "policy"
    assert result.payload["rejected_paths"] == ["b.c"]
    assert _git(repo, "rev-parse", "HEAD").stdout.strip() == base
    assert runtime.mutation_generation == 0


def test_root_commit_changed_paths_are_preflighted(tmp_path):
    repo = tmp_path / "root-repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.name", "CVE Test")
    _git(repo, "config", "user.email", "cve@example.com")
    (repo / "base.c").write_text("base\n", encoding="utf-8")
    _git(repo, "add", "--", "base.c")
    _commit(repo, "base")
    branch = _git(repo, "branch", "--show-current").stdout.strip()
    _git(repo, "checkout", "-q", "--orphan", "source-root")
    _git(repo, "rm", "-q", "-rf", "--cached", ".")
    for path in repo.iterdir():
        if path.name != ".git" and path.is_file():
            path.unlink()
    (repo / "root.c").write_text("root\n", encoding="utf-8")
    _git(repo, "add", "--", "root.c")
    root_commit = _commit(repo, "source root")
    _git(repo, "checkout", "-q", branch)
    runtime = _runtime(repo, {"root.c"})
    result = runtime.dispatch("git_cherry_pick_start", {"revision": root_commit})
    assert result.success
    assert result.payload["changed_paths"] == ["root.c"]


def test_rename_copy_and_deletion_paths_are_all_preflighted(repository):
    repo, _, branch = repository
    _git(repo, "checkout", "-q", "-b", "source")
    _git(repo, "mv", "a.c", "renamed.c")
    (repo / "copy.c").write_text((repo / "b.c").read_text(encoding="utf-8"), encoding="utf-8")
    (repo / "b.c").unlink()
    _git(repo, "add", "-A")
    source = _commit(repo, "rename copy delete")
    _git(repo, "checkout", "-q", branch)
    runtime = _runtime(repo, {"renamed.c", "copy.c"})
    result = runtime.dispatch("git_cherry_pick_start", {"revision": source})
    assert not result.success
    rejected = set(result.payload["rejected_paths"])
    assert "a.c" in rejected
    assert "b.c" in rejected


def test_gitlink_change_is_refused_before_mutation(repository):
    repo, base, branch = repository
    _git(repo, "checkout", "-q", "-b", "source")
    _git(repo, "update-index", "--add", "--cacheinfo", f"160000,{base},module")
    source = _commit(repo, "add gitlink")
    _git(repo, "checkout", "-q", branch)
    runtime = _runtime(repo, {"module"})
    result = runtime.dispatch("git_cherry_pick_start", {"revision": source})
    assert not result.success and result.error_kind == "policy"
    assert result.payload["rejected_paths"] == ["module"]
    assert runtime.mutation_generation == 0


def test_symlink_change_is_refused_before_mutation(repository):
    repo, base, branch = repository
    _git(repo, "checkout", "-q", "-b", "source")
    (repo / "a.c").unlink()
    (repo / "a.c").symlink_to("b.c")
    _git(repo, "add", "--", "a.c")
    source = _commit(repo, "replace file with symlink")
    _git(repo, "checkout", "-q", branch)
    runtime = _runtime(repo, {"a.c"})
    result = runtime.dispatch("git_cherry_pick_start", {"revision": source})
    assert not result.success and result.error_kind == "policy"
    assert result.payload["rejected_paths"] == ["a.c"]
    assert _git(repo, "rev-parse", "HEAD").stdout.strip() == base


def test_submodule_status_parses_gitlinks_without_materializing_them(repository):
    repo, base, _ = repository
    _git(repo, "update-index", "--add", "--cacheinfo", f"160000,{base},module")
    _commit(repo, "gitlink")
    runtime = _runtime(repo, {"module"})
    result = runtime.dispatch("git_submodule_status", {})
    assert result.success
    assert result.payload["submodules"] == [{
        "path": "module", "recorded_commit": base, "stage": 0,
    }]
    assert not (repo / "module").exists()


def test_conflict_restore_stage_continue_and_trusted_message(repository):
    repo, _, branch = repository
    editor_marker = repo / "editor-ran"
    editor = repo / "evil-editor"
    editor.write_text(f"#!/bin/sh\ntouch {editor_marker}\n", encoding="utf-8")
    editor.chmod(0o755)
    _git(repo, "config", "core.editor", str(editor))
    _git(repo, "config", "sequence.editor", str(editor))
    source = _make_source_commit(
        repo, branch, message="upstream subject\n\nupstream body\n\nSigned-off-by: Up Stream")
    (repo / "a.c").write_text("stable\n", encoding="utf-8")
    _git(repo, "add", "--", "a.c")
    _commit(repo, "stable")
    runtime = _runtime(repo, {"a.c"})
    assert runtime.dispatch(
        "git_cherry_pick_start", {"revision": source}).payload["conflicted"] is True
    restored = runtime.dispatch(
        "git_restore_conflict", {"path": "a.c", "side": "theirs"})
    assert restored.success
    assert runtime.dispatch("git_stage", {"paths": ["a.c"]}).success
    continued = runtime.dispatch(
        "git_cherry_pick_continue", {"resolution_note": "adapted stable API"})
    assert continued.success
    message = _git(repo, "log", "-1", "--format=%B").stdout
    assert message.startswith("upstream subject\n\nupstream body")
    assert "Signed-off-by: Up Stream" in message
    assert message.count("Backport-resolution: adapted stable API") == 1
    assert message.count("AI-Generated: yocto-security-tools:gpt-test") == 1
    assert not editor_marker.exists()


def test_commit_message_builder_is_idempotent_and_preserves_original():
    original = (
        "subject\n\nbody\n\n(cherry picked from commit abc)\n\n"
        " Backport-Resolution: spoofed note\n\n"
        "\tASSISTED-BY: OPENAI:spoofed-model\n\n"
        "Backport-resolution: old note\n\nAI-Generated: yocto-security-tools:old-model\n")
    first = build_cherry_pick_message(original, "new note", "new-model")
    second = build_cherry_pick_message(first, "new note", "new-model")
    assert first == second
    assert first.startswith("subject\n\nbody\n\n(cherry picked from commit abc)")
    assert first.count("Backport-resolution:") == 1
    assert first.count("AI-Generated: yocto-security-tools:") == 1


def test_abort_and_skip_require_active_cherry_pick(repository):
    repo, _, _ = repository
    runtime = _runtime(repo, {"a.c"})
    for tool in ("git_cherry_pick_abort", "git_cherry_pick_skip"):
        result = runtime.dispatch(tool, {})
        assert not result.success and result.error_kind == "policy"
    assert runtime.mutation_generation == 0


@pytest.mark.parametrize("action", ["abort", "skip"])
def test_abort_and_skip_active_single_conflict(repository, action):
    repo, before, branch = repository
    source = _make_source_commit(repo, branch)
    (repo / "a.c").write_text("stable\n", encoding="utf-8")
    _git(repo, "add", "--", "a.c")
    before = _commit(repo, "stable")
    runtime = _runtime(repo, {"a.c"})
    runtime.dispatch("git_cherry_pick_start", {"revision": source})
    result = runtime.dispatch(f"git_cherry_pick_{action}", {})
    assert result.success
    assert _git(repo, "rev-parse", "HEAD").stdout.strip() == before
    assert not (repo / ".git" / "CHERRY_PICK_HEAD").exists()


@pytest.mark.parametrize("action", ["abort", "skip"])
def test_abort_and_skip_refuse_unrelated_tracked_changes(repository, action):
    repo, _, branch = repository
    source = _make_source_commit(repo, branch)
    (repo / "a.c").write_text("stable\n", encoding="utf-8")
    _git(repo, "add", "--", "a.c")
    before = _commit(repo, "stable")
    runtime = _runtime(repo, {"a.c", "b.c"})
    runtime.dispatch("git_cherry_pick_start", {"revision": source})
    (repo / "b.c").write_text("unrelated user edit\n", encoding="utf-8")
    result = runtime.dispatch(f"git_cherry_pick_{action}", {})
    assert not result.success and result.error_kind == "policy"
    assert result.payload["rejected_paths"] == ["b.c"]
    assert _git(repo, "rev-parse", "HEAD").stdout.strip() == before
    assert (repo / "b.c").read_text(encoding="utf-8") == "unrelated user edit\n"
    assert (repo / ".git" / "CHERRY_PICK_HEAD").exists()


def test_abort_restores_trusted_baseline_when_fix_path_is_out_of_scope(repository):
    repo, _, branch = repository
    source = _make_source_commit(repo, branch, path="b.c", content="upstream b\n")
    (repo / "b.c").write_text("stable b\n", encoding="utf-8")
    _git(repo, "add", "--", "b.c")
    before = _commit(repo, "stable b")
    cherry_pick = _git(repo, "cherry-pick", source, check=False)
    assert cherry_pick.returncode != 0
    runtime = _runtime(repo, {"a.c"})

    result = runtime.dispatch("git_cherry_pick_abort", {})

    assert result.success
    assert result.payload["discarded_paths"] == ["b.c"]
    assert _git(repo, "rev-parse", "HEAD").stdout.strip() == before
    assert (repo / "b.c").read_text(encoding="utf-8") == "stable b\n"
    assert not (repo / ".git" / "CHERRY_PICK_HEAD").exists()
    assert not _git(repo, "status", "--porcelain").stdout


def test_skip_discards_typed_moved_path_adaptation_before_followup(repository):
    repo, _, branch = repository
    source = _make_source_commit(repo, branch, content="upstream\n")
    moved = repo / "moved" / "a.c"
    moved.parent.mkdir()
    moved.write_text("stable moved\n", encoding="utf-8")
    (repo / "a.c").unlink()
    _git(repo, "add", "-A")
    before = _commit(repo, "move a")
    cherry_pick = _git(repo, "cherry-pick", source, check=False)
    assert cherry_pick.returncode != 0
    runtime = _runtime(repo, {"a.c", "moved/a.c"})
    adapted = runtime.dispatch("replace_in_file", {
        "path": "moved/a.c",
        "old_text": "stable moved\n",
        "new_text": "adapted moved\n",
        "expected_count": 1,
    })
    assert adapted.success

    result = runtime.dispatch("git_cherry_pick_skip", {})

    assert result.success
    assert result.payload["discarded_paths"] == ["a.c", "moved/a.c"]
    assert _git(repo, "rev-parse", "HEAD").stdout.strip() == before
    assert moved.read_text(encoding="utf-8") == "stable moved\n"
    assert not (repo / ".git" / "CHERRY_PICK_HEAD").exists()
    assert not _git(repo, "status", "--porcelain").stdout


def test_revert_to_baseline_restores_typed_mutation_to_session_root(repository):
    """Regression test for the stuck cve-agent --backend openai session: a
    verified fix cannot be committed (e.g. missing Git identity), and the
    model needs a reliable way to reach a clean worktree to escalate via
    finish(needs_human) instead of hand-constructing a reverse patch.
    """
    repo, base, _ = repository
    runtime = _runtime(repo, {"a.c"})
    mutated = runtime.dispatch("replace_in_file", {
        "path": "a.c",
        "old_text": "base\n",
        "new_text": "fixed but uncommittable\n",
        "expected_count": 1,
    })
    assert mutated.success
    assert (repo / "a.c").read_text(encoding="utf-8") == "fixed but uncommittable\n"

    result = runtime.dispatch("revert_to_baseline", {})

    assert result.success
    assert result.payload == {
        "reverted": True,
        "head": base,
        "discarded_paths": ["a.c"],
    }
    assert (repo / "a.c").read_text(encoding="utf-8") == "base\n"
    assert not _git(repo, "status", "--porcelain").stdout
    assert _git(repo, "rev-parse", "HEAD").stdout.strip() == base


def test_revert_to_baseline_is_a_noop_with_no_typed_mutations(repository):
    repo, base, _ = repository
    runtime = _runtime(repo, {"a.c"})

    result = runtime.dispatch("revert_to_baseline", {})

    assert result.success
    assert result.payload == {"reverted": True, "head": base, "discarded_paths": []}
    assert not _git(repo, "status", "--porcelain").stdout


def test_revert_to_baseline_refuses_during_active_cherry_pick(repository):
    repo, _, branch = repository
    source = _make_source_commit(repo, branch)
    (repo / "a.c").write_text("stable\n", encoding="utf-8")
    _git(repo, "add", "--", "a.c")
    _commit(repo, "stable")
    runtime = _runtime(repo, {"a.c", "b.c"})
    started = runtime.dispatch("git_cherry_pick_start", {"revision": source})
    assert started.payload["conflicted"] is True

    result = runtime.dispatch("revert_to_baseline", {})

    assert not result.success
    assert "in progress" in result.payload["error"]


def test_rollback_still_refuses_external_edit_after_typed_mutation(repository):
    repo, _, branch = repository
    source = _make_source_commit(repo, branch)
    (repo / "a.c").write_text("stable\n", encoding="utf-8")
    _git(repo, "add", "--", "a.c")
    _commit(repo, "stable")
    runtime = _runtime(repo, {"a.c", "b.c"})
    assert runtime.dispatch(
        "git_cherry_pick_start", {"revision": source}).payload["conflicted"] is True
    assert runtime.dispatch("git_restore_conflict", {
        "path": "a.c", "side": "ours"}).success
    (repo / "b.c").write_text("external edit\n", encoding="utf-8")
    assert runtime.dispatch("git_stage", {"paths": ["b.c"]}).success

    result = runtime.dispatch("git_cherry_pick_abort", {})

    assert not result.success and result.error_kind == "policy"
    assert result.payload["rejected_paths"] == ["b.c"]
    assert (repo / "b.c").read_text(encoding="utf-8") == "external edit\n"
    assert (repo / ".git" / "CHERRY_PICK_HEAD").exists()


def test_rollback_refuses_external_edit_to_path_from_completed_operation(repository):
    repo, base, branch = repository
    source_b = _make_source_commit(
        repo, branch, path="b.c", content="upstream b\n")
    _git(repo, "checkout", "-q", "-b", "source-a", base)
    (repo / "a.c").write_text("upstream a\n", encoding="utf-8")
    _git(repo, "add", "--", "a.c")
    source_a = _commit(repo, "upstream a")
    _git(repo, "checkout", "-q", branch)
    (repo / "a.c").write_text("stable a\n", encoding="utf-8")
    _git(repo, "add", "--", "a.c")
    _commit(repo, "stable a")
    runtime = _runtime(repo, {"a.c", "b.c"})
    first = runtime.dispatch("git_cherry_pick_start", {"revision": source_b})
    assert first.success and first.payload["conflicted"] is False
    trusted = _git(repo, "rev-parse", "HEAD").stdout.strip()
    second = runtime.dispatch("git_cherry_pick_start", {"revision": source_a})
    assert second.success and second.payload["conflicted"] is True
    (repo / "b.c").write_text("unrelated external edit\n", encoding="utf-8")

    result = runtime.dispatch("git_cherry_pick_abort", {})

    assert not result.success and result.error_kind == "policy"
    assert result.payload["rejected_paths"] == ["b.c"]
    assert _git(repo, "rev-parse", "HEAD").stdout.strip() == trusted
    assert (repo / "b.c").read_text(encoding="utf-8") == "unrelated external edit\n"
    assert (repo / ".git" / "CHERRY_PICK_HEAD").exists()


def test_unauthorized_staged_path_is_caught_before_continue(repository):
    repo, _, branch = repository
    source = _make_source_commit(repo, branch)
    (repo / "a.c").write_text("stable\n", encoding="utf-8")
    _git(repo, "add", "--", "a.c")
    _commit(repo, "stable")
    runtime = _runtime(repo, {"a.c"})
    runtime.dispatch("git_cherry_pick_start", {"revision": source})
    runtime.dispatch("git_restore_conflict", {"path": "a.c", "side": "theirs"})
    runtime.dispatch("git_stage", {"paths": ["a.c"]})
    (repo / "outside.c").write_text("outside\n", encoding="utf-8")
    _git(repo, "add", "--", "outside.c")
    result = runtime.dispatch("git_cherry_pick_continue", {})
    assert not result.success and result.error_kind == "policy"
    assert result.payload["rejected_paths"] == ["outside.c"]
    assert (repo / ".git" / "CHERRY_PICK_HEAD").exists()


def test_allowed_but_unexpected_staged_path_is_caught_before_continue(repository):
    repo, _, branch = repository
    source = _make_source_commit(repo, branch)
    (repo / "a.c").write_text("stable\n", encoding="utf-8")
    _git(repo, "add", "--", "a.c")
    _commit(repo, "stable")
    runtime = _runtime(repo, {"a.c", "b.c"})
    runtime.dispatch("git_cherry_pick_start", {"revision": source})
    runtime.dispatch("git_restore_conflict", {"path": "a.c", "side": "theirs"})
    runtime.dispatch("git_stage", {"paths": ["a.c"]})
    (repo / "b.c").write_text("unexpected\n", encoding="utf-8")
    _git(repo, "add", "--", "b.c")
    result = runtime.dispatch("git_cherry_pick_continue", {})
    assert not result.success and result.error_kind == "policy"
    assert result.payload["rejected_paths"] == ["b.c"]
    assert result.payload["recovery_tool"] == "git_cherry_pick_skip"
    assert result.payload["reapply_after_rollback"] is True
    assert (repo / ".git" / "CHERRY_PICK_HEAD").exists()


def test_missing_tracked_symlink_cannot_be_staged_by_typed_tool(repository):
    repo, _, _ = repository
    (repo / "a.c").unlink()
    (repo / "a.c").symlink_to("b.c")
    _git(repo, "add", "--", "a.c")
    _commit(repo, "tracked symlink")
    (repo / "a.c").unlink()
    runtime = _runtime(repo, {"a.c"})
    result = runtime.dispatch("git_stage", {"paths": ["a.c"]})
    assert not result.success and result.error_kind == "policy"


def test_symlink_staged_outside_runtime_is_caught_before_continue(repository):
    repo, _, branch = repository
    source = _make_source_commit(repo, branch)
    (repo / "a.c").write_text("stable\n", encoding="utf-8")
    _git(repo, "add", "--", "a.c")
    _commit(repo, "stable")
    runtime = _runtime(repo, {"a.c"})
    runtime.dispatch("git_cherry_pick_start", {"revision": source})
    (repo / "a.c").unlink()
    (repo / "a.c").symlink_to("b.c")
    _git(repo, "add", "--", "a.c")
    result = runtime.dispatch("git_cherry_pick_continue", {})
    assert not result.success and result.error_kind == "policy"
    assert result.payload["rejected_paths"] == ["a.c"]


@pytest.mark.parametrize("kind", ["hardlink", "fifo", "oversized"])
def test_hostile_cherry_pick_message_is_refused_without_external_mutation(
        repository, tmp_path, kind):
    if kind == "fifo" and not hasattr(os, "mkfifo"):
        pytest.skip("requires POSIX FIFOs")
    repo, _, branch = repository
    source = _make_source_commit(repo, branch)
    (repo / "a.c").write_text("stable\n", encoding="utf-8")
    _git(repo, "add", "--", "a.c")
    _commit(repo, "stable")
    runtime = _runtime(repo, {"a.c"})
    runtime.dispatch("git_cherry_pick_start", {"revision": source})
    runtime.dispatch("git_restore_conflict", {"path": "a.c", "side": "theirs"})
    runtime.dispatch("git_stage", {"paths": ["a.c"]})
    message = repo / ".git" / "MERGE_MSG"
    message.unlink()
    outside = tmp_path / "outside-message"
    outside.write_text("must survive\n", encoding="utf-8")
    if kind == "hardlink":
        os.link(outside, message)
    elif kind == "fifo":
        os.mkfifo(message)
    else:
        message.write_bytes(b"x" * (MAX_GIT_MESSAGE_BYTES + 1))
    started = time.monotonic()
    result = runtime.dispatch("git_cherry_pick_continue", {})
    assert time.monotonic() - started < 1
    assert not result.success
    assert result.error_kind in {"policy", "operation"}
    assert outside.read_text(encoding="utf-8") == "must survive\n"
    assert (repo / ".git" / "CHERRY_PICK_HEAD").exists()


def test_oversized_sequencer_metadata_cannot_enable_skip(repository):
    repo, _, branch = repository
    source = _make_source_commit(repo, branch)
    (repo / "a.c").write_text("stable\n", encoding="utf-8")
    _git(repo, "add", "--", "a.c")
    _commit(repo, "stable")
    runtime = _runtime(repo, {"a.c"})
    runtime.dispatch("git_cherry_pick_start", {"revision": source})
    sequencer = repo / ".git" / "sequencer"
    sequencer.mkdir()
    (sequencer / "todo").write_bytes(b"x" * (64 * 1024 + 1))
    result = runtime.dispatch("git_cherry_pick_skip", {})
    assert not result.success and result.error_kind == "operation"
    assert (repo / ".git" / "CHERRY_PICK_HEAD").exists()


def test_scope_hook_remains_defense_in_depth_for_unauthorized_staging(repository):
    repo, _, _ = repository
    install_scope_hook(repo, {"a.c"})
    try:
        (repo / "outside.c").write_text("outside\n", encoding="utf-8")
        _git(repo, "add", "--", "outside.c")
        rejected = _git(repo, "commit", "-m", "outside", check=False)
        assert rejected.returncode != 0
        assert "BLOCKED by CVE agent" in rejected.stderr
    finally:
        remove_scope_hook(repo)


def test_scope_hook_catches_unauthorized_file_added_after_final_preflight(repository):
    repo, _, branch = repository
    source = _make_source_commit(repo, branch)
    (repo / "a.c").write_text("stable\n", encoding="utf-8")
    _git(repo, "add", "--", "a.c")
    _commit(repo, "stable")
    runtime = _runtime(repo, {"a.c"})
    runtime.dispatch("git_cherry_pick_start", {"revision": source})
    runtime.dispatch("git_restore_conflict", {"path": "a.c", "side": "theirs"})
    runtime.dispatch("git_stage", {"paths": ["a.c"]})
    (repo / "outside.c").write_text("outside\n", encoding="utf-8")

    original_run = runtime._executor.run
    introduced = False

    def introduce_after_preflight(operation, argv, output_limit=None):
        nonlocal introduced
        if operation == "cherry_pick_continue" and not introduced:
            introduced = True
            _git(repo, "add", "--", "outside.c")
        return original_run(operation, argv, output_limit)

    install_scope_hook(repo, {"a.c"})
    try:
        with patch.object(runtime._executor, "run", side_effect=introduce_after_preflight):
            result = runtime.dispatch("git_cherry_pick_continue", {})
        assert not result.success and result.error_kind == "operation"
        assert "BLOCKED by CVE agent" in result.payload["error"]
        assert (repo / ".git" / "CHERRY_PICK_HEAD").exists()
    finally:
        remove_scope_hook(repo)


def test_session_snapshot_captures_head_and_initial_operation_state(repository):
    repo, head, _ = repository
    runtime = _runtime(repo, {"a.c"})
    assert runtime.repository_snapshot.head == head
    assert runtime.repository_snapshot.operations == {
        "cherry_pick": False, "merge": False, "rebase": False, "revert": False,
    }
    trusted = runtime.trusted_git_state
    assert trusted.session_root_head == head
    assert trusted.trusted_head == head
    assert trusted.session_root_tree == trusted.trusted_tree
    assert trusted.last_host_git_operation is None
    assert trusted.mutation_generation == 0
    assert trusted.built_generation is None
    assert len(trusted.allowed_path_digest) == 64


def test_executor_bounds_output_and_enforces_timeout(tmp_path):
    repo = tmp_path / "executor"
    repo.mkdir()
    noisy = tmp_path / "fake-git"
    noisy.write_text(
        "#!/usr/bin/env python3\n"
        "import sys, time\n"
        "if sys.argv[-1] == 'slow':\n"
        "    time.sleep(10)\n"
        "else:\n"
        "    sys.stdout.write('x' * 10000)\n",
        encoding="utf-8",
    )
    noisy.chmod(noisy.stat().st_mode | stat.S_IXUSR)
    limits = GitToolLimits(max_output_bytes=64, max_command_seconds=1)
    executor = GitCommandExecutor(repo, SessionDeadline.from_timeout(5), limits)
    with patch("cve_agent.openai_git_tools.GIT_EXECUTABLE", str(noisy)):
        bounded = executor.run("status", ["status"])
        started = time.monotonic()
        timed = executor.run("status", ["status", "slow"])
    assert len(bounded.stdout.encode()) == 64
    assert bounded.stdout_truncated is True
    assert timed.timed_out is True
    assert time.monotonic() - started < 3


def test_no_forbidden_git_forms_appear_in_runtime_source():
    source = Path(__file__).parents[2] / "cve_agent" / "openai_git_tools.py"
    text = source.read_text(encoding="utf-8")
    for forbidden in (
        "reset --hard", "clean -", "push --force",
        "submodule update", "submodule foreach",
    ):
        assert forbidden not in text


def test_audit_records_paths_and_revision_without_message_content(repository):
    repo, head, _ = repository
    runtime = _runtime(repo, {"a.c"})
    shown = runtime.dispatch("git_show", {"revision": head, "paths": ["a.c"]})
    audit = shown.audit.to_dict()
    assert audit["revision"] == head
    assert audit["paths"] == ["a.c"]
    assert "base subject" not in str(audit)

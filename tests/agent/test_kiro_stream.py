# Copyright (C) 2026 Ericsson AB
# SPDX-License-Identifier: MIT
"""Tests for the kiro-cli stream-json console renderer.

Event shapes are trimmed copies of real kiro-cli 3.8.1 ``--output-format
stream-json`` output from the V3 and V2 engines. The expected console text
mirrors what the V2 engine's plain text output printed.
"""
import json

from cve_agent import kiro_backend as kb
from cve_agent.kiro_backend import KiroBackend
from cve_agent.kiro_stream import KiroStreamRenderer


def _su(update):
    return json.dumps({"type": "sessionUpdate",
                       "data": {"sessionId": "s", "update": update}}) + "\n"


def _thought(text):
    return _su({"sessionUpdate": "agent_thought_chunk",
                "content": {"type": "text", "text": text}})


def _message(text):
    return _su({"sessionUpdate": "agent_message_chunk",
                "content": {"type": "text", "text": text}})


def _text(text):
    return [{"type": "content", "content": {"type": "text", "text": text}}]


V3_SESSION = [
    json.dumps({"type": "runStarted", "data": {"payloadSchema": "acp", "engine": "v3"}}) + "\n",
    _su({"sessionUpdate": "session_info_update", "_meta": {}}),
    _thought("I need to"), _thought(" check the tree.\nThen read a.txt."),
    _su({"sessionUpdate": "tool_call", "toolCallId": "t1", "title": "Check git status",
         "kind": "execute", "rawInput": {"command": "git status"}}),
    _su({"sessionUpdate": "tool_call_update", "toolCallId": "t1", "status": "in_progress",
         "rawInput": {"command": "git status"}}),
    _su({"sessionUpdate": "tool_call_update", "toolCallId": "t1", "status": "completed",
         "title": "Check git status",
         "content": _text("Output:\nOn branch master\n\n\nExit Code: 0"),
         "rawOutput": {"output": "On branch master\n", "exitCode": 0}}),
    _su({"sessionUpdate": "tool_call", "toolCallId": "r1", "title": "Read File",
         "kind": "read", "rawInput": {"path": "a.txt", "offset": None, "limit": None}}),
    _su({"sessionUpdate": "tool_call_update", "toolCallId": "r1", "status": "completed",
         "content": _text('<file name="a.txt" language="plaintext" >\n<content>\n'
                          'line1\nline2\n\n</content>\n</file>')}),
    _su({"sessionUpdate": "tool_call", "toolCallId": "e1", "title": "Replace in File",
         "kind": "edit", "status": "in_progress",
         "rawInput": {"path": "a.txt", "oldStr": "line2", "newStr": "line3"}}),
    _su({"sessionUpdate": "tool_call_update", "toolCallId": "e1", "status": "pending",
         "content": [{"type": "diff", "path": "", "oldText": "", "newText": ""}]}),
    _su({"sessionUpdate": "tool_call_update", "toolCallId": "e1", "status": "completed",
         "content": [{"type": "diff", "path": "file:///a.txt",
                      "oldText": "line1\nline2\n", "newText": "line1\nline3\n"}],
         "rawOutput": {"message": "Replaced text in a.txt"}}),
    _su({"sessionUpdate": "tool_call", "toolCallId": "t2", "title": "Build",
         "kind": "execute", "rawInput": {"command": "devtool build libxml2"}}),
    _su({"sessionUpdate": "tool_call_update", "toolCallId": "t2", "status": "failed",
         "content": _text("Output:\ntree.c:42: error: 'SIZE_MAX' undeclared\nmore\n\n\n"
                          "Exit Code: 1")}),
    _message("D"), _message("ONE"),
    json.dumps({"type": "metadata", "data": {"meteringUsage": [
        {"value": 0.25, "unit": "credit", "unitPlural": "credits"}],
        "turnDurationMs": 83000}}) + "\n",
    json.dumps({"type": "runFinished", "data": {"status": "success",
                                                "stopReason": "end_turn"}}) + "\n",
]


def _render(lines):
    renderer = KiroStreamRenderer(clock=lambda: 0.0)
    out = "".join(renderer.feed(line) for line in lines) + renderer.close()
    return renderer, out


def test_renders_v3_session_like_v2_text_output():
    """Regression: V3 runs logged only "[tool] <title> → ok" lines; the log
    must show what V2's text output did (command, its output, file reads,
    edit diffs, timings, the reply and the credits summary)."""
    renderer, out = _render(V3_SESSION)
    assert out == (
        "[thinking] I need to check the tree.\n"
        "[thinking] Then read a.txt.\n"
        "\n"
        "I will run the following command: git status (using tool: shell)\n"
        "\n"
        "On branch master\n"
        " - Completed in 0.00s\n"
        "\n"
        "Reading file: a.txt, all lines (using tool: read)\n"
        "\n"
        " ✓ Successfully read 12 bytes from a.txt\n"
        " - Completed in 0.00s\n"
        "\n"
        "I'll modify the following file: a.txt (using tool: write)\n"
        "\n"
        "  1, 1: line1\n"
        "- 2   : line2\n"
        "+    2: line3\n"
        "Updating: a.txt\n"
        " - Completed in 0.00s\n"
        "\n"
        "I will run the following command: devtool build libxml2 (using tool: shell)\n"
        "\n"
        "tree.c:42: error: 'SIZE_MAX' undeclared\n"
        "more\n"
        " ✗ Command failed with exit code 1\n"
        " - Failed in 0.00s\n"
        "\n"
        "> DONE\n"
        "\n"
        " ▸ Credits: 0.25 • Time: 1m 23s\n"
    )
    assert renderer.credits == 0.25
    assert renderer.final_status == "success"


def test_tool_duration_is_timed_from_start():
    ticks = iter([0.0, 10.0, 10.5])
    renderer = KiroStreamRenderer(clock=lambda: next(ticks))
    renderer.feed(_su({"sessionUpdate": "tool_call", "toolCallId": "t", "kind": "execute",
                       "rawInput": {"command": "true"}}))
    out = renderer.feed(_su({"sessionUpdate": "tool_call_update", "toolCallId": "t",
                             "status": "completed"}))
    assert out == " - Completed in 0.50s\n\n"


def test_v2_tool_call_shape():
    # V2 puts the output in a separate update without a status, then a
    # completed update; its title already contains the command.
    lines = [
        _su({"sessionUpdate": "tool_call", "toolCallId": "t1", "title": "Running: git status",
             "kind": "execute", "rawInput": {"command": "git status"}}),
        _su({"sessionUpdate": "tool_call_update", "toolCallId": "t1",
             "content": _text("On branch master")}),
        _su({"sessionUpdate": "tool_call_update", "toolCallId": "t1", "kind": "execute",
             "status": "completed", "title": "Running: git status"}),
    ]
    _, out = _render(lines)
    assert out == ("I will run the following command: git status (using tool: shell)\n\n"
                   "On branch master\n - Completed in 0.00s\n\n")


def test_v2_edit_shows_path_not_operation():
    _, out = _render([_su({"sessionUpdate": "tool_call", "toolCallId": "t", "kind": "edit",
                           "title": "Editing big.c",
                           "rawInput": {"command": "strReplace", "path": "big.c"}})])
    assert out == "I'll modify the following file: big.c (using tool: write)\n\n"


def test_new_file_is_created():
    _, out = _render([
        _su({"sessionUpdate": "tool_call", "toolCallId": "w", "title": "Write File",
             "kind": "edit", "rawInput": {"path": "conclusion.json", "content": "{}\n"}}),
        _su({"sessionUpdate": "tool_call_update", "toolCallId": "w", "status": "completed",
             "content": [{"type": "diff", "oldText": "", "newText": "{}\n"}]}),
    ])
    assert out == ("I'll create the following file: conclusion.json (using tool: write)\n\n"
                   "+    1: {}\nCreating: conclusion.json\n - Completed in 0.00s\n\n")


def test_read_range_and_directory():
    _, out = _render([
        _su({"sessionUpdate": "tool_call", "toolCallId": "r", "title": "Read File",
             "kind": "read", "rawInput": {"path": "tree.c", "offset": 433, "limit": 42}}),
        _su({"sessionUpdate": "tool_call", "toolCallId": "d", "title": "List Directory",
             "kind": "search", "rawInput": {"path": "/src", "depth": None}}),
        _su({"sessionUpdate": "tool_call_update", "toolCallId": "d", "status": "completed",
             "content": _text("Contents of /src:\n  [DIR] .git\n  [FILE] a.txt")}),
    ])
    assert "Reading file: tree.c, from line 434 to 475 (using tool: read)\n" in out
    assert "Reading directory: /src (using tool: read)\n" in out
    assert " ✓ Successfully read directory /src (2 entries)\n" in out


def test_failed_non_shell_tool_shows_reason():
    _, out = _render([
        _su({"sessionUpdate": "tool_call", "toolCallId": "r", "title": "Read File",
             "kind": "read", "rawInput": {"path": "gone.c"}}),
        _su({"sessionUpdate": "tool_call_update", "toolCallId": "r", "status": "failed",
             "content": _text("Permission denied: gone.c is outside the allowed paths")}),
    ])
    assert out.endswith(" ✗ Permission denied: gone.c is outside the allowed paths\n"
                        " - Failed in 0.00s\n\n")


def test_credits_sum_across_turns_and_none_without_metering():
    meta = json.dumps({"type": "metadata", "data": {"meteringUsage": [{"value": 1.5}]}}) + "\n"
    renderer, _ = _render([meta, meta])
    assert renderer.credits == 3.0
    renderer, _ = _render([json.dumps({"type": "metadata", "data": {}}) + "\n"])
    assert renderer.credits is None


def test_credits_summary_matches_v2_parser():
    from cve_agent.metrics import parse_kiro_credits
    _, out = _render(V3_SESSION)
    assert parse_kiro_credits(out) == 0.25


def test_non_json_lines_pass_through_and_flush_buffer():
    _, out = _render([_message("hello"), "[INFO] some log line\n"])
    assert out == "> hello\n\n[INFO] some log line\n"


def test_unsuccessful_run_is_reported():
    line = json.dumps({"type": "runFinished",
                       "data": {"status": "error", "stopReason": "max_tokens"}}) + "\n"
    _, out = _render([line])
    assert out == "[kiro] run finished: status=error stopReason=max_tokens\n"


def test_malformed_events_never_raise():
    _, out = _render([
        json.dumps({"type": "sessionUpdate", "data": "nope"}) + "\n",
        json.dumps({"type": "sessionUpdate", "data": {"update": {
            "sessionUpdate": "tool_call_update", "status": "failed", "content": "bad"}}}) + "\n",
        json.dumps({"type": "sessionUpdate", "data": {"update": {
            "sessionUpdate": "tool_call_update", "toolCallId": "x", "status": "completed",
            "content": [{"type": "diff", "oldText": 3}], "rawOutput": {"output": 5}}}}) + "\n",
        json.dumps({"type": "metadata", "data": {"meteringUsage": ["x"]}}) + "\n",
        "[1, 2]\n",
    ])
    assert "[1, 2]" in out


def test_stream_json_flag_only_for_headless_runs():
    cmd = KiroBackend._build_kiro_cmd("p", None, "m", interactive=False, stream_json=True)
    assert cmd[-3:] == ["--output-format", "stream-json", "p"]
    cmd = KiroBackend._build_kiro_cmd("p", None, "m", interactive=True, stream_json=True)
    assert "--output-format" not in cmd


class _FakeProc:
    def __init__(self, lines, stderr_lines=()):
        self.stdout = iter(lines)
        self.stderr = iter(stderr_lines)

    def wait(self, timeout=None):
        return 0

    def kill(self):
        pass


def test_headless_session_uses_stream_and_reads_credits(monkeypatch, tmp_path, capsys):
    """Regression: on V3 the headless text output showed neither reasoning nor
    tool inputs and had no Credits: line. With stream-json available the
    session must request it, render it, and take credits from metadata."""
    seen = {}

    def fake_popen(cmd, **kwargs):
        seen["cmd"] = cmd
        seen["stderr"] = kwargs.get("stderr")
        return _FakeProc(V3_SESSION, ["[INFO] kas log line\n"])

    monkeypatch.setattr(kb, "chat_supports", lambda option: option == "stream-json")
    monkeypatch.setattr("cve_agent.kiro_backend.subprocess.Popen", fake_popen)
    monkeypatch.setattr(KiroBackend, "_check_resolution", lambda self, ws: True)
    monkeypatch.setattr("cve_agent.kiro_backend.build_git_env", lambda: {})

    result = KiroBackend().run_session("prompt", tmp_path, set(), "model", 60,
                                       interactive=False)

    assert "--output-format" in seen["cmd"]
    # stderr must not share the event pipe (see test_split_event_is_not_dumped)
    assert seen["stderr"] == kb.subprocess.PIPE
    out = capsys.readouterr().out
    assert "[INFO] kas log line" in out
    assert "[thinking] I need to check the tree." in out
    assert "I will run the following command: devtool build libxml2 (using tool: shell)" in out
    assert "tree.c:42: error: 'SIZE_MAX' undeclared" in out
    assert '"sessionUpdate"' not in out
    assert result.credits == 0.25
    assert result.credits_unit == "credits"


def _edit_event(original):
    """A completed edit event embedding the whole original file, as kiro-cli
    3.8.1 emits for "Replace in File" (``_meta.kiro.preview``)."""
    return _su({"sessionUpdate": "tool_call_update", "toolCallId": "e1",
                "status": "completed", "title": "Replace in File",
                "rawInput": {"path": "tree.c", "oldStr": "a\n\tb", "newStr": "c"},
                "_meta": {"kiro": {"preview": {"originalContent": original}}}})


def test_large_event_does_not_dump_embedded_file():
    big = "\t/* filler */\n" * 30000
    _, out = _render([_su({"sessionUpdate": "tool_call", "toolCallId": "e1", "kind": "edit",
                           "title": "Replace in File", "rawInput": {"path": "tree.c"}}),
                      _edit_event(big)])
    assert out == ("I'll modify the following file: tree.c (using tool: write)\n\n"
                   "Updating: tree.c\n - Completed in 0.00s\n\n")


def test_edit_diff_shows_only_changed_hunks():
    old = "".join(f"line {i}\n" for i in range(1, 2001))
    new = old.replace("line 1000\n", "changed\n")
    _, out = _render([
        _su({"sessionUpdate": "tool_call", "toolCallId": "e", "kind": "edit",
             "title": "Replace in File", "rawInput": {"path": "f", "oldStr": "x"}}),
        _su({"sessionUpdate": "tool_call_update", "toolCallId": "e", "status": "completed",
             "content": [{"type": "diff", "oldText": old, "newText": new}]}),
    ])
    assert "   999,  999: line 999\n- 1000      : line 1000\n+       1000: changed\n" in out
    assert "line 500" not in out


def test_split_event_is_not_dumped():
    """Regression: a stderr log line written into the middle of a huge event
    line split it; the unparseable halves were echoed raw, flooding the
    console with the whole file as escaped JSON."""
    line = _edit_event("\t/* filler */\n" * 30000)
    cut = len(line) // 2
    first = line[:cut] + "[INFO] [KRS] <-- GenerateAssistantResponseCommand done\n"
    second = line[cut:]
    _, out = _render([first, second])
    assert out.count("[kiro] skipped") == 2
    assert "filler" not in out
    assert len(out) < 200


def test_short_non_json_line_still_passes_through():
    _, out = _render(["kiro-cli: warning\n"])
    assert out == "kiro-cli: warning\n"


def test_long_thought_is_clipped():
    text = "\n".join(f"step {i} " + "y" * 600 for i in range(100))
    _, out = _render([_thought(text), _message("ok")])
    lines = out.splitlines()
    thinking = [ln for ln in lines if ln.startswith("[thinking]")]
    assert len(thinking) == 41
    assert thinking[-1] == "[thinking] … (60 more lines)"
    assert all(len(ln) < 520 for ln in lines)
    assert out.endswith("\n> ok\n\n")


def test_strreplace_edit_header_and_footer_agree():
    """Regression: a ``command: strReplace`` edit was headed "modify" but
    footed "Replacing" because header and footer classified edits separately."""
    _, out = _render([
        _su({"sessionUpdate": "tool_call", "toolCallId": "e", "kind": "edit",
             "title": "Edit", "rawInput": {"path": "f", "command": "strReplace"}}),
        _su({"sessionUpdate": "tool_call_update", "toolCallId": "e", "status": "completed"}),
    ])
    assert "I'll modify the following file: f (using tool: write)" in out
    assert "Updating: f\n" in out

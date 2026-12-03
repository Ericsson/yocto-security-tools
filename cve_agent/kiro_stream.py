# Copyright (C) 2026 Ericsson AB
# SPDX-License-Identifier: MIT
"""Render kiro-cli ``--output-format stream-json`` events for the console.

kiro-cli's V3 text output names each tool ("Run Command") but shows neither
its input, its output, nor the model's reasoning. Its ``stream-json`` mode,
supported by both engines, emits the session's ACP events as JSON Lines
instead: thought and message chunks, tool calls with their raw input and
output, tool status updates, and per-turn metering.
:class:`KiroStreamRenderer` turns those into the same console log the V2
engine's text output produced, so CI logs read the same on either engine::

    I will run the following command: git diff (using tool: shell)

    <command output>
     - Completed in 0.51s

    Reading file: src/a.c, all lines (using tool: read)
     ✓ Successfully read 1234 bytes from src/a.c
     - Completed in 0.00s

    I'll modify the following file: src/a.c (using tool: write)

      41, 41: context
    - 42    : removed
    +     42: added
    Updating: src/a.c
     - Completed in 0.01s

    > The model's reply.

The model's reasoning (which V2 never showed) is added as ``[thinking]``
lines, and the run ends with V2's ``▸ Credits: … • Time: …`` summary line.

Like :mod:`cve_agent.openai_console` this is cosmetic and best-effort: it
never raises on unexpected input, and a line that is not a JSON event (e.g. a
log line kiro-cli writes to stderr) is passed through unchanged.
"""
import difflib
import json
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

# V2's tool name for each ACP tool kind, shown as "(using tool: <name>)".
_KIND_TOOL = {"read": "read", "search": "read", "edit": "write", "delete": "write",
              "move": "write", "execute": "shell", "fetch": "web_fetch"}

# rawInput keys worth showing for a non-shell, non-file tool call.
_INPUT_KEYS = ("query", "pattern", "path", "file_path", "filePath", "url")


def _clip(line: str, limit: int) -> str:
    return line if len(line) <= limit else line[:limit] + "…"


def _first_line(text: str, limit: int = 200) -> str:
    return _clip(text.strip().splitlines()[0] if text.strip() else "", limit)


# Longest non-JSON stdout line echoed verbatim. Event lines can be hundreds of
# kilobytes (an edit event may embed the whole original file); one that fails
# to parse must not be dumped onto the console.
_PASSTHROUGH_LIMIT = 500


# Caps for rendered reasoning blocks, so a pasted file in the model's
# reasoning cannot flood the console. Replies, tool output and edit diffs are
# shown in full, as V2 did.
_BLOCK_LINE_LIMIT = 500
_BLOCK_MAX_LINES = 40


def _clip_block(text: str) -> list[str]:
    """Non-empty lines of ``text``, each clipped, at most ``_BLOCK_MAX_LINES``."""
    lines = [_clip(ln, _BLOCK_LINE_LIMIT) for ln in text.splitlines() if ln.strip()]
    if len(lines) > _BLOCK_MAX_LINES:
        extra = len(lines) - _BLOCK_MAX_LINES
        lines = lines[:_BLOCK_MAX_LINES] + [f"… ({extra} more lines)"]
    return lines


def _passthrough(line: str) -> str:
    if len(line) <= _PASSTHROUGH_LIMIT:
        return line
    return f"[kiro] skipped {len(line)}-byte unparseable output line\n"


def _str(raw: Mapping, *keys: str) -> str:
    """First non-empty string value among ``keys`` in ``raw``."""
    for key in keys:
        value = raw.get(key)
        if isinstance(value, str) and value:
            return value
    return ""


def _int(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _read_range(raw: Mapping) -> str:
    """V2's "all lines" / "from line A to B" for a file read."""
    offset, limit = _int(raw.get("offset")), _int(raw.get("limit"))
    start, end = _int(raw.get("start_line")), _int(raw.get("end_line"))
    if offset is not None or limit is not None:
        start = (offset or 0) + 1
        end = start + limit - 1 if limit is not None else None
    if start is None and end is None:
        return "all lines"
    if end is None:
        return f"from line {start} to end of file"
    return f"from line {start or 1} to {end}"


def _render_diff(old: str, new: str) -> list[str]:
    """``old`` → ``new`` as V2's line-numbered diff, one context line per hunk."""
    a, b = old.splitlines(), new.splitlines()
    width = len(str(max(len(a), len(b), 1)))
    out: list[str] = []
    matcher = difflib.SequenceMatcher(None, a, b)
    for index, group in enumerate(matcher.get_grouped_opcodes(1)):
        if index:
            out.append("")
        for tag, i1, i2, j1, j2 in group:
            if tag == "equal":
                out += [f"  {i + 1:>{width}}, {j + 1:>{width}}: {a[i]}"
                        for i, j in zip(range(i1, i2), range(j1, j2), strict=True)]
                continue
            out += [f"- {i + 1:<{width}}  {'':>{width}}: {a[i]}" for i in range(i1, i2)]
            out += [f"+ {'':>{width}}  {j + 1:>{width}}: {b[j]}" for j in range(j1, j2)]
    return out


def _texts(content: object) -> str:
    """Concatenated text items of a tool update's ``content`` list."""
    parts = []
    for item in content if isinstance(content, list) else ():
        inner = item.get("content") if isinstance(item, Mapping) else None
        text = inner.get("text") if isinstance(inner, Mapping) else None
        if isinstance(text, str):
            parts.append(text)
    return "\n".join(parts)


def _diffs(content: object) -> list[Mapping]:
    return [item for item in (content if isinstance(content, list) else ())
            if isinstance(item, Mapping) and item.get("type") == "diff"]


_EXIT_CODE_RE = re.compile(r"\s*Exit Code:\s*(-?\d+)\s*$")
_FILE_BODY_RE = re.compile(r"<content>\n?(.*?)\n?</content>", re.DOTALL)


def _duration(seconds: float) -> str:
    """V2's ``Time:`` format: ``45s``, ``1m 23s``, ``1h 2m 3s``."""
    total = int(round(seconds))
    hours, rest = divmod(total, 3600)
    minutes, secs = divmod(rest, 60)
    if hours:
        return f"{hours}h {minutes}m {secs}s"
    return f"{minutes}m {secs}s" if minutes else f"{secs}s"


@dataclass
class _Call:
    """What is known about one tool call while it runs."""
    title: str
    kind: str
    raw: Mapping
    start: float
    content: object = None
    raw_output: Mapping = field(default_factory=dict)

    @property
    def path(self) -> str:
        return _str(self.raw, "path", "file_path", "filePath")

    @property
    def is_directory_read(self) -> bool:
        return "directory" in self.title.lower() and bool(self.path)

    @property
    def edit_op(self) -> str:
        """``append``, ``modify`` (string replace) or ``create`` for an edit."""
        command, title = _str(self.raw, "command").lower(), self.title.lower()
        if "append" in command or "append" in title:
            return "append"
        if ("oldStr" in self.raw or "old_str" in self.raw or command == "strreplace"
                or "replace" in title):
            return "modify"
        return "create"


class KiroStreamRenderer:
    """Stateful renderer for one kiro-cli ``stream-json`` session.

    Thought and message chunks arrive a few tokens at a time; they are
    buffered and emitted as one block when the next non-chunk event (or the
    end of the stream) arrives. A tool call prints V2's "I will run…" /
    "Reading file…" header when it starts, and its output, diff or result and
    a ``- Completed in`` line (timed from its start) when it finishes.

    Attributes:
        credits: Total credits reported by ``metadata`` events, or ``None``
            if none reported any.
        final_status: ``status`` of the ``runFinished`` event, if seen.
    """

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self.credits: float | None = None
        self.final_status: str | None = None
        self._clock = clock
        self._started = clock()
        self._turn_ms = 0.0
        self._buffer_kind: str | None = None
        self._buffer: list[str] = []
        self._calls: dict[str, _Call] = {}

    def feed(self, line: str) -> str:
        """Consume one stdout line and return the text to print ('' for none)."""
        try:
            event = json.loads(line)
        except ValueError:
            event = None
        if not isinstance(event, Mapping) or "type" not in event:
            return self._flush() + _passthrough(line)
        try:
            return self._event(event)
        except Exception:  # cosmetic: never break the session on odd input
            return ""

    def close(self) -> str:
        """Flush any buffered thought/message text at end of stream."""
        return self._flush()

    def _flush(self) -> str:
        if not self._buffer:
            return ""
        text = "".join(self._buffer).strip()
        kind, self._buffer_kind, self._buffer = self._buffer_kind, None, []
        if not text:
            return ""
        if kind == "thought":
            return "".join(f"[thinking] {ln}\n" for ln in _clip_block(text)) + "\n"
        return f"> {text}\n\n"

    def _chunk(self, kind: str, update: Mapping) -> str:
        content = update.get("content")
        text = content.get("text") if isinstance(content, Mapping) else None
        if not isinstance(text, str):
            return ""
        out = self._flush() if self._buffer_kind not in (None, kind) else ""
        self._buffer_kind = kind
        self._buffer.append(text)
        return out

    def _event(self, event: Mapping) -> str:
        etype = event.get("type")
        data = event.get("data")
        data = data if isinstance(data, Mapping) else {}
        if etype == "metadata":
            for usage in data.get("meteringUsage") or ():
                value = usage.get("value") if isinstance(usage, Mapping) else None
                if isinstance(value, int | float):
                    self.credits = (self.credits or 0.0) + float(value)
            turn_ms = data.get("turnDurationMs")
            if isinstance(turn_ms, int | float):
                self._turn_ms += float(turn_ms)
            return ""
        if etype == "runFinished":
            return self._finished(data)
        if etype != "sessionUpdate":
            return ""
        update = data.get("update")
        if not isinstance(update, Mapping):
            return ""
        kind = update.get("sessionUpdate")
        if kind == "agent_thought_chunk":
            return self._chunk("thought", update)
        if kind == "agent_message_chunk":
            return self._chunk("message", update)
        if kind in ("tool_call", "tool_call_update"):
            return self._tool(update)
        return ""

    def _finished(self, data: Mapping) -> str:
        self.final_status = data.get("status")
        out = self._flush()
        if self.final_status not in (None, "success"):
            out += (f"[kiro] run finished: status={self.final_status} "
                    f"stopReason={data.get('stopReason', '?')}\n")
        if self.credits is not None:
            seconds = (self._turn_ms / 1000 if self._turn_ms
                       else self._clock() - self._started)
            out += f" ▸ Credits: {self.credits:.2f} • Time: {_duration(seconds)}\n"
        return out

    def _tool(self, update: Mapping) -> str:
        call_id = str(update.get("toolCallId"))
        call = self._calls.get(call_id)
        out = ""
        if call is None:
            raw = update.get("rawInput")
            call = _Call(title=str(update.get("title") or "tool"),
                         kind=str(update.get("kind") or ""),
                         raw=raw if isinstance(raw, Mapping) else {},
                         start=self._clock())
            self._calls[call_id] = call
            out = self._flush() + self._header(call) + "\n\n"
        # Later updates repeat or complete the input and carry the output
        # (V2 sends the output in a status-less update before "completed").
        raw = update.get("rawInput")
        if isinstance(raw, Mapping) and raw:
            call.raw = raw
        if update.get("content"):
            call.content = update.get("content")
        if isinstance(update.get("rawOutput"), Mapping):
            call.raw_output = update["rawOutput"]
        status = update.get("status")
        if status in ("completed", "failed"):
            del self._calls[call_id]
            out += self._flush() + self._result(call, status == "completed")
        return out

    @staticmethod
    def _header(call: _Call) -> str:
        tool = _KIND_TOOL.get(call.kind, call.kind or "tool")
        raw = call.raw
        if call.kind == "execute":
            command = _str(raw, "command") or call.title
            return f"I will run the following command: {command} (using tool: shell)"
        if call.kind == "edit" and call.path:
            verb = "append to" if call.edit_op == "append" else call.edit_op
            return f"I'll {verb} the following file: {call.path} (using tool: write)"
        if call.kind == "read" and call.path:
            return f"Reading file: {call.path}, {_read_range(raw)} (using tool: read)"
        if call.is_directory_read:
            return f"Reading directory: {call.path} (using tool: read)"
        query = _str(raw, "query", "pattern")
        if call.kind == "search" and query:
            where = f" in {call.path}" if call.path else ""
            return f"Searching for: {query}{where} (using tool: {tool})"
        detail = _first_line(_str(raw, *_INPUT_KEYS))
        return f"{call.title}" + (f": {detail}" if detail else "") + f" (using tool: {tool})"

    def _result(self, call: _Call, ok: bool) -> str:
        elapsed = f"{self._clock() - call.start:.2f}s"
        text = _texts(call.content)
        lines: list[str] = []
        if call.kind == "execute":
            output = call.raw_output.get("output")
            if not isinstance(output, str):
                output = text.removeprefix("Output:").lstrip("\n")
                output = _EXIT_CODE_RE.sub("", output)
            if output.strip():
                lines.append(output.rstrip("\n"))
            code = _int(call.raw_output.get("exitCode"))
            match = _EXIT_CODE_RE.search(text)
            if code is None and match:
                code = int(match.group(1))
            if not ok:
                lines.append(" ✗ Command failed" + (f" with exit code {code}" if code else ""))
        elif call.kind == "edit":
            for diff in _diffs(call.content):
                old, new = diff.get("oldText"), diff.get("newText")
                if isinstance(old, str) and isinstance(new, str) and (old or new):
                    lines += _render_diff(old, new)
            if ok and call.path:
                lines.append(f"{self._edit_verb(call)}: {call.path}")
            elif not ok:
                lines.append(f" ✗ {_first_line(text) or 'Edit failed'}")
        elif not ok:
            lines.append(f" ✗ {_first_line(text) or 'Tool failed'}")
        elif call.kind == "read" and call.path:
            match = _FILE_BODY_RE.search(text)
            body = match.group(1) if match else text
            size = len(body.encode("utf-8", errors="replace"))
            lines.append(f" ✓ Successfully read {size} bytes from {call.path}")
        elif call.is_directory_read:
            entries = [ln for ln in text.splitlines()[1:] if ln.strip()]
            lines.append(f" ✓ Successfully read directory {call.path} "
                         f"({len(entries)} entries)")
        elif text.strip():
            lines.append(f" ✓ {_first_line(text)}")
        lines.append(f" - {'Completed' if ok else 'Failed'} in {elapsed}")
        return "\n".join(lines) + "\n\n"

    @staticmethod
    def _edit_verb(call: _Call) -> str:
        """V2's past-the-header label for a finished edit."""
        if call.edit_op == "append":
            return "Appending to"
        if call.edit_op == "modify":
            return "Updating"
        old = next((d.get("oldText") for d in _diffs(call.content)), None)
        return "Creating" if old == "" else "Replacing"

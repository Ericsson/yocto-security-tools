# Interfaces

## Plugin Interfaces

### CveSource (Extractor Plugin)

```python
class CveSource:
    name: str = ''
    cli_args: list[tuple[list[str], dict]] = ()

    def setup(self, args, cfg) -> None: ...
    def is_enabled(self, args) -> bool: ...
    def extract(self, cve_id: str, stats: dict) -> tuple[list, list, list, list]: ...
    def enrich(self, cve_id: str, result: dict, metadata: dict, args) -> None: ...
    def deduce_component(self, cve_id: str, cache: str) -> str | None: ...
```

**Registration**: `SOURCE_REGISTRY.append(MySource())`

**Return format for `extract()`**:
- `hashes`: `[{'hash': str, 'url': str, 'source': str}]`
- `patches`: `[{'url': str, 'tags': str}]`
- `series`: `[{'pull_url': str, 'commits': [str]}]`
- `references`: `[str]`

### AIBackend (Agent Plugin)

```python
class AIBackend:
    name: str = ""
    default_model: str | None = "claude-sonnet-5"

    def run_session(self, prompt: str, workspace_path: Path,
                   allowed_files: set, model: str,
                   timeout: int, interactive: bool) -> SessionResult: ...
    def is_available(self) -> bool: ...
    def setup(self, **kwargs) -> None: ...
    def configure(self, options: Mapping[str, object],
                  environ: Mapping[str, str] | None = None) -> None: ...
    def resolve_model(self, requested: str | None,
                      environ: Mapping[str, str] | None = None) -> str: ...
    def tool_preamble(self) -> str: ...
    def assembled_instructions(self) -> str: ...
    def verify(self) -> VerifyResult: ...   # used by --verify-backend; defaults to is_available()
```

**Registration**: `register_backend(MyBackend())`

**SessionResult**:
```python
@dataclass
class SessionResult:
    resolved: bool
    duration: float
    transcript_path: Path | None = None
    failure_reason: str = ""
    credits: float | None = None        # backend-reported cost, if parseable
    credits_unit: str | None = None
    outcome: ResultOutcome | None = None  # typed outcome (cve_agent/result.py)
```

Backend selectors: `kiro`, `claude`, `openai`, or `openai-<profile>` (reserved
namespace, resolved by `resolve_backend_selector()`). A named profile loads
`openai-<profile>.cfg` from the repository `etc/` directory or from an absolute
`CVE_AGENT_OPENAI_CONFIG_DIR` (see `openai_profile.py`, `docs/openai-compatible-backend.md`).

`assembled_instructions()` always prepends one backend-specific tool preamble
to the packaged backend-neutral instructions. It does not consume the stable
Kiro-prefixed XDG prompt copy.

### Native OpenAI filesystem tools

`cve_agent.openai_tools.openai_tool_schemas()` generates OpenAI-compatible
function schemas from the same `TOOL_CONTRACTS` used by
`FileToolRuntime.dispatch()`. Available tools are:

- `list_directory`
- `read_file`, `read_file_range` (exact numbered lines plus the file SHA-256)
- `search_text` (literal search over an explicit path list)
- `replace_in_file`
- `replace_lines` (line-range replace guarded by the current file SHA-256)
- `apply_patch_hunks`
- `write_file` (`create_only` or `replace_only`)
- `delete_file`

Workspace reads are generic but bounded. Absolute reads are accepted only
under the configured agent/context root. Mutations require an exact normalized
match in the session `allowed_files` set. There are no command, argv, shell,
glob, regex, subprocess, or Python-expression fields.

### Native OpenAI Git tools

`cve_agent.openai_git_tools.native_openai_tool_schemas()` combines the file
contracts with the closed Git contracts used by `GitToolRuntime.dispatch()`.
The Git tools are:

- inspection: `git_status`, `git_diff`, `git_show`, `git_log`,
  `git_unmerged_files`, `git_conflict_regions`, and `git_submodule_status`;
- exact-path mutation: `git_stage`, `git_unstage`, `git_remove`, and
  `git_restore_conflict`;
- commit recording: `git_commit(paths, message)` and
  `git_amend(paths, message_mode, message?)`;
- lifecycle: `git_cherry_pick_start`, `git_cherry_pick_continue`,
  `git_cherry_pick_abort`, and `git_cherry_pick_skip`;
- recovery: `revert_to_baseline` discards typed-tool file changes so a
  `needs_human`/`not_applicable` finish can pass the clean-worktree check.

The dispatcher has no generic `git`, command, flags, config, environment,
executable, hook, shell, or pathspec field. Revisions resolve to immutable
commits before use. Cherry-pick start examines a raw root-aware tree diff and
refuses out-of-scope paths, gitlinks, and merge commits before mutation.
Commit/amend reject active operations, conflicts, unauthorized or unexpected
staged paths, stage only exact named paths, and verify the resulting tree diff.
Messages are byte-bounded and never become model-controlled Git options.

### Native OpenAI host tools

`cve_agent.openai_host_tools.complete_openai_tool_schemas()` adds two closed
host operations to the file and Git contracts:

- `build_recipe` takes one optional boolean, `clean`. Host code validates/derives
  the recipe and executes exactly `devtool build <recipe>` (or `devtool build -c`
  when `clean=true`, allowed once per session and only to recover from a missing
  generated-file failure) in the workspace.
- `finish` accepts `status` from `done`, `not_applicable`, or `needs_human`, a
  bounded reason, and an optional bounded `done` summary. Host checks decide
  whether the result becomes terminal.

All native operations share one `SessionDeadline`. In interactive mode,
inspection is prompt-free while file/Git mutations, build, and terminal
creation pass through the injectable approval gate. Approval decisions are
`approve_once`, `approve_class`, `deny`, or `timeout`; non-TTY and EOF deny.
Generic file mutation rejects `conclusion.json` even when it appears in
`allowed_files`.

Native Git/build children omit proxy, Git SSH, SSH-agent, and unrelated secret
variables, force the C locale, and drop PATH entries below model-readable or
model-writable session roots.

### Native OpenAI Chat Completions client

`OpenAIChatCompletionsClient.complete(messages, tools)` performs exactly one
non-streaming exchange and does not execute returned tools. The request fields
are `model`, `messages`, `stream: false`, and `max_tokens`; nonempty tool lists
add `tools` and `tool_choice: auto`. The client supplies `Content-Type` and an
optional bearer credential from the configured environment-variable name.
Callers cannot supply headers, URLs, or optional provider extensions.

The first response choice must contain an assistant message with string/null
content and/or a bounded list of uniquely identified function calls. String
arguments are preserved without semantic JSON validation. Object arguments
from Ollama-compatible servers are accepted and converted to compact JSON.
Content arrays and other response representations are rejected.

Loopback HTTP explicitly disables ambient proxies. Opted-in remote endpoints
retain `requests` proxy-environment behavior. Automatic redirects are always
disabled.

The portable endpoint contract is `POST <api-root>/chat/completions`,
non-streaming JSON, `messages`, function `tools`, assistant `tool_calls`, and
stable call IDs echoed in later `role: tool` messages. `/models`, Responses API
state, streaming, provider reasoning extensions, multimodal input, and
arbitrary custom tools are not part of this interface.

Default client bounds are 128 messages, 64 tool schemas/calls, 256 KiB per
message, 64 KiB per schema, 1 MiB serialized request, 1 MiB decoded response,
128/64 KiB response headers, 512 KiB assistant content, 256 KiB function
arguments, JSON depth 32, and 20,000 JSON nodes. The default retry policy makes at most three attempts and
retries only connection failures, 429, 502, 503, and 504. Transport timeouts,
HTTP 500, other 4xx, malformed JSON, protocol errors, and policy errors do not
retry. Numeric `Retry-After` and exponential backoff are capped at two seconds
by default and may not consume the remaining shared deadline.

### Native OpenAI multi-turn session

`OpenAICompatibleBackend.run_session()` constructs one shared deadline, a
mandatory protected transcript, `OpenAIHostToolRuntime`, and
`OpenAIAgentLoop`. The first messages are the native preamble plus shared agent
instructions as `system`, followed by the existing guarded-session prompt as
`user`. The generated context remains readable only through the explicitly
authorized agent-directory root.

For every assistant response the loop appends the complete assistant message,
then one compact JSON `role: tool` result per call with its exact
`tool_call_id`. Results contain `success`, `mutated`, `terminal`, mutation
`generation`, and an explicit `recoverable` value; successful results use
`data`, while failures add `error` and `policy_category`. Calls execute in
response order. A successful `finish` is the only resolved path.

Default loop-only limits are 16 calls per response and three consecutive
nonprogress responses; configured `max_steps` and `max_tool_calls` supply the
turn and total-call bounds. One corrective message is allowed after a
text-only stop. A second stop, `length`, `content_filter`, an unsupported
finish reason, deadline expiry, client/protocol exhaustion, or audit failure
returns an unresolved `SessionResult`.

Native transcripts use
`<agent_dir>/openai-<sanitized-model>-<pid>-<time_ns>.jsonl`, mode `0600`.
They store bounded metadata and truncated assistant text, never request
headers, raw credentials, full environments, or file/build result content.
Credential values and bearer-token forms are redacted defensively.
Unresolved results carry a stable `failure_reason` for user display; raw server
bodies and transport exception details remain below the UI boundary.

Configuration precedence is field-specific:

- model: `--model`, `CVE_AGENT_OPENAI_MODEL`; no default and no
  `OPENAI_MODEL` fallback;
- API root: `--openai-base-url`, `CVE_AGENT_OPENAI_BASE_URL`,
  `OPENAI_BASE_URL`, local Ollama default;
- key-variable name: `--openai-api-key-env`,
  `CVE_AGENT_OPENAI_API_KEY_ENV`, then `OPENAI_API_KEY` as the default name;
- limits and opt-ins: their CLI option, corresponding
  `CVE_AGENT_OPENAI_*` variable, then the documented default.

Loopback HTTP requires no opt-in or key. Non-loopback endpoints require
`--openai-allow-remote`/`CVE_AGENT_OPENAI_ALLOW_REMOTE`; non-loopback HTTP also
requires the separate insecure-transport opt-in.

## CLI Interfaces

Flag lists below were taken from each tool's `--help`; run it for exact
defaults and wording.

### cve-metadata-extractor

```
cve-metadata-extractor [OPTIONS]

Input (at least one required):
  --yocto-summary FILE        Yocto cve-summary.json or sbom-cve-check output
  --cve-id ID [ID ...]        One or more CVE IDs
  --cve-component-name N      Component name (with --cve-id)
  --cve-component-version V   Component version (with --cve-id)
  --historical                Include backported-patch CVEs

Output:
  --output FILE               Output JSON (default: cve-metadata.json)
  --cache DIR                 Cache directory (default: XDG cache)/cves
  --refresh                   Skip cache, fetch fresh data
  --download-patches          Download .patch files, extract Debian source patches
  --reprocess-missing-series  Re-fetch PR/issue data for CVEs lacking series
  --reprocess-existing        Re-run all enabled sources for CVEs already in
                              --output and merge additively (no input needed)
  --checkpoint-interval S     Periodic save interval; 0 disables (default: 60)

OpenEmbedded:
  --check-oe                  Check fix status in OE branches
  --oe-branch B               Branch to check (default: scarthgap)
  --check-lts-collab          With --check-oe, also search meta-lts-collab
  --oe-token T                or OPENEMBEDDED_TOKEN
  --repo-dir DIR              Git repositories directory

Sources (disable with --no-*):
  --no-debian --no-cvelistv5 --no-nvd --no-osv --no-uct
  --debian-tracker-dir / --debian-release / --cvelistv5-dir /
  --nvd-dir (NVD is off unless a directory is given) / --uct-dir

Plugin sources (flags come from extra/ plugins when present; may be absent):
  --bdba-url/--bdba-token, --blackduck-url/--blackduck-api-token,
  --cve-ndjson, --security-bulletin-url
```

Config file override is via `CVE_EXTRACTOR_CONFIG` (there is no `--config` flag).

### cve-corrector

```
cve-corrector [OPTIONS]

Input:
  --cve-id ID, --cve-info FILE
  --fix-url URL           Repeatable. One URL = one fix; two or more form one
                          ordered dependent series, all must apply
  --recipe NAME           Required with --fix-url without --cve-info
  --skip-source SOURCE    Repeatable; ignore fix commits from this source
  --mainline-parent N     1-based parent for a selected merge fix commit

Workflow mode:
  --continue              Resume after manual conflict resolution
  --edit                  Stop after applying the patch for manual edits
  --manual                Set up environment only
  --dry-run               Validate inputs, change nothing
  --mark-not-applicable R Write CVE_STATUS entry instead of patching

Output:
  --meta-layer DIR, --bbappend, --bbappend-dir DIR

Build control:
  --skip-build, --skip-ptest, --skip-cve-applicability, --clean

Environment:
  --mirror-dir DIR, --premirror URL, -y/--yes
  --sign-off              Add Signed-off-by (default off; preserved on --continue
                          unless passed again)
  -v/--verbose
```

### cve-agent

```
cve-agent [OPTIONS]

Input (exactly one of):
  --cve-id ID | --cve-list FILE | --verify-backend
Other input:
  --cve-info FILE, --fix-url URL (repeatable), --recipe NAME,
  --mainline-parent N, --skip-source SOURCE (repeatable)

AI session:
  --backend NAME          kiro (default), claude, openai, or openai-<profile>
  --model NAME            kiro/claude default: claude-sonnet-5; openai needs
                          --model or CVE_AGENT_OPENAI_MODEL (a profile may supply it)
  --max-retries N         Resolution attempts (default: 3)
  --session-timeout SECS  Per session (default: 600)
  --trust                 Skip human review; cannot combine with --sign-off
  --no-knowledge          No pattern lookups, nothing saved
  -i, --interactive       Human-in-the-loop; native openai prompts before side effects

OpenAI-compatible backend:
  --openai-base-url, --openai-api-key-env NAME, --openai-max-steps (20),
  --openai-max-tool-calls (100), --openai-max-consecutive-no-progress (3),
  --openai-max-saturation-grace-turns (3), --openai-max-output-tokens (8192),
  --openai-connect-timeout (10), --openai-request-timeout (120),
  --openai-temperature, --openai-top-p,
  --openai-reasoning-effort {none,low,medium,high,xhigh,max},
  --openai-allow-remote, --openai-allow-insecure-remote-http

Build control:
  --skip-ptest, --skip-cve-applicability, --clean
  --security-gate {verified,equivalent}   Minimum semantic status for release
                                          success (default: equivalent)
Output / environment:
  --meta-layer DIR, --bbappend, --mirror-dir DIR, --sign-off
```

`--cve-info` is optional for both corrector and agent when `--fix-url` and
`--recipe` are given.

### cve-oe-backport

```
cve-oe-backport --repo-dir DIR --layer-dir DIR [OPTIONS]

  --repo-dir DIR       Local OE repository clones (required)
  --layer-dir DIR      Existing layer root for output (required)
  --cve-info FILE      Metadata input (default: ./cve-metadata.json)
  --status-cache FILE  Status cache (default: REPO_DIR/oe-status-cache.json)
  --package NAME       Repeatable; limit to a package
  --cve-id CVE-ID      Repeatable; limit to a CVE
  --dry-run            Report planned output without writing
```

## Inter-Process Interface

The agent communicates with the corrector via:

| Channel | Format |
|---------|--------|
| Invocation | `subprocess.run([python, -m, cve_corrector, ...])` |
| Exit code | Integer 0–12, 16, 17 from the corrector (see `shared/exit_codes.py`; 13–15 are agent-only) |
| Handoff | Versioned repository-state contract (`shared/handoff.py`, `cve_corrector/handoff.py`; see `docs/corrector-agent-handoff.md`) |
| State file | `<state_dir>/<recipe>.json` (WorkflowState serialized) |
| Conclusion | `<agent_dir>/conclusion.json` (legacy backend output; native host writes only after verified `finish`) |
| Feedback | `<agent_dir>/feedback.txt` (consumed and deleted on next context build) |

## Environment Variable Interface

| Variable | Consumer | Purpose |
|----------|----------|---------|
| `BBPATH` | corrector, agent | Yocto build environment (required) |
| `BUILDDIR` | corrector | Build directory for state/workspace paths |
| `GITHUB_TOKEN` | extractor | GitHub API authentication for PR metadata |
| `OPENEMBEDDED_TOKEN` | extractor | OE mailing list API access |
| `CVE_EXTRACTOR_CONFIG` | extractor | Override config.json path |
| `CVE_TOOLS_DATA_DIR` | all | Override XDG data directory |
| `CVE_TOOLS_CACHE_DIR` | all | Override XDG cache directory |
| `CVE_EXTRA_SOURCES_DIR` | extractor | Override plugin directory |
| `CVE_EXTRA_BACKENDS_DIR` | agent | Override backend plugin directory |
| `CVE_AGENT_OPENAI_MODEL` | agent | Required model for `openai` when `--model` is omitted |
| `CVE_AGENT_OPENAI_BASE_URL` | agent | OpenAI-compatible API root |
| `CVE_AGENT_OPENAI_API_KEY_ENV` | agent | Name of the environment variable containing an API key |
| `CVE_AGENT_OPENAI_MAX_STEPS` | agent | Maximum model turns per session |
| `CVE_AGENT_OPENAI_MAX_TOOL_CALLS` | agent | Maximum total tool calls per session |
| `CVE_AGENT_OPENAI_MAX_OUTPUT_TOKENS` | agent | Maximum output tokens per response |
| `CVE_AGENT_OPENAI_CONNECT_TIMEOUT` | agent | Connection timeout in seconds |
| `CVE_AGENT_OPENAI_REQUEST_TIMEOUT` | agent | Request timeout in seconds |
| `CVE_AGENT_OPENAI_CONFIG_DIR` | agent | Absolute directory holding `openai-<profile>.cfg` files |
| `CVE_AGENT_OPENAI_MAX_CONSECUTIVE_NO_PROGRESS` | agent | No-progress turn limit (1–10) |
| `CVE_AGENT_OPENAI_MAX_SATURATION_GRACE_TURNS` | agent | Extra turns for inspection saturation (1–10) |
| `CVE_AGENT_OPENAI_TEMPERATURE` / `_TOP_P` / `_REASONING_EFFORT` | agent | Optional portable sampling/reasoning settings |
| `CVE_AGENT_KIRO_ENGINE` | agent | Pin the kiro-cli engine (`v2`/`v3`) for the kiro backend |
| `CVE_AGENT_OPENAI_ALLOW_REMOTE` | agent | Explicit opt-in for non-loopback endpoints |
| `CVE_AGENT_OPENAI_ALLOW_INSECURE_REMOTE_HTTP` | agent | Separate opt-in for remote HTTP |
| `OPENAI_BASE_URL` | agent | Standard fallback API root for the `openai` backend |
| `OPENAI_API_KEY` | agent | Default optional API-key environment variable |
| `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `NO_PROXY` | native OpenAI HTTP client | Used only for opted-in remote endpoints; loopback bypasses ambient proxies and redirects remain disabled |

## File Format Interfaces

### cve-metadata.json (Pipeline Data)

```json
{
  "CVE-2024-1234": {
    "name": "openssl",
    "hashes": ["abc123..."],
    "hash_details": [{"hash": "abc123", "url": "https://...", "source": "debian"}],
    "series": [{"pull_url": "...", "commits": ["hash1", "hash2"]}],
    "patches": [{"url": "...", "tags": "patch"}]
  }
}
```

### WorkflowState JSON (Resume State)

```json
{
  "workspace_path": "/path/to/workspace/sources/recipe",
  "cve_id": "CVE-2024-1234",
  "recipe": "openssl",
  "commit_hash": "abc123",
  "hash_details": [...],
  "meta_layer": "/path/to/meta-layer",
  "skip_build": false,
  "skip_ptest": false,
  "current_step": "cherry_pick",
  "series_state": null
}
```

### knowledge.json (Pattern Store)

```json
[
  {
    "conflict_type": "function_signature",
    "recipe": "openssl",
    "file_pattern": "*.c",
    "resolution_summary": "Adapted foo_v2() to foo_v1() API",
    "cve_id": "CVE-2024-1234",
    "timestamp": "2026-01-15T10:30:00Z",
    "upstream_sha": "abc123",
    "affected_files": ["src/foo.c"],
    "per_file_changes": {"src/foo.c": "Changed signature"},
    "diff_stat": "1 file changed, 3 insertions(+), 2 deletions(-)"
  }
]
```

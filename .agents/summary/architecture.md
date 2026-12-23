# Architecture

## System Overview

```mermaid
graph LR
    subgraph "Pipeline"
        E["cve-metadata-extractor"]
        C["cve-corrector"]
        A["cve-agent"]
    end
    E -->|cve-metadata.json| C
    C -->|exit code + state| A
    A -->|subprocess| C
    subgraph "External"
        D["Debian Tracker"]
        O["OSV API"]
        N["NVD / CVEList V5"]
        UCT["Ubuntu CVE Tracker (default)"]
        Y["Yocto devtool"]
        AI["AI backend (kiro-cli, claude, or OpenAI-compatible endpoint)"]
    end
    E --> D & O & N & UCT
    C --> Y
    A --> AI
```

## Dependency Graph (Internal)

```mermaid
graph BT
    shared["shared (leaf)"]
    extractor["cve_metadata_extractor"]
    backport["cve_oe_backport"]
    corrector["cve_corrector"]
    agent["cve_agent"]
    extractor --> shared
    backport --> extractor
    backport --> shared
    corrector --> shared
    agent --> shared
    agent -.->|subprocess only| corrector
```

**Invariant**: `shared` has zero upward dependencies. The only tool-package dependency is `cve_oe_backport` importing OE repository configuration from `cve_metadata_extractor`; all packages may depend on `shared`. The agent invokes the corrector only via `subprocess.run()`.

`cve_oe_backport` depends on the extractor for OE repository configuration and on `shared` for patch metadata annotation. The corrector uses the same `shared.patch` helpers while keeping workflow-state decisions in `cve_corrector`.

## Process Isolation

The agent and corrector run in separate processes:

```mermaid
sequenceDiagram
    participant Agent as cve-agent
    participant Corrector as cve-corrector
    participant AI as AI backend

    Agent->>Corrector: subprocess.run([python, -m, cve_corrector, ...])
    Corrector-->>Agent: exit code (0-12, 16, 17)
    alt Recoverable (1, 3, 4)
        Agent->>AI: spawn session with context
        AI-->>Agent: resolved / timed out
        Agent->>Corrector: re-run with --continue
    else Unrecoverable (2, 5-12, 16, 17)
        Agent-->>Agent: escalate immediately
    end
```

This design ensures:
- Corrector crashes don't take down the agent
- AI sessions operate in an isolated git workspace
- State is persisted to disk between invocations (resume after interruption)

## Plugin System

Both the extractor and agent support runtime plugin discovery, through the
same `shared.plugins.load_plugins()` helper (extractor:
`CVE_EXTRA_SOURCES_DIR`, agent: `CVE_EXTRA_BACKENDS_DIR`):

```mermaid
graph TD
    subgraph "Plugin Loading"
        dir["extra/ directory"]
        env["CVE_EXTRA_SOURCES_DIR / CVE_EXTRA_BACKENDS_DIR"]
        loader["shared.plugins.load_plugins() ->
importlib.util.spec_from_file_location"]
    end
    dir --> loader
    env -->|override| dir
    loader -->|CveSource| SR["SOURCE_REGISTRY"]
    loader -->|AIBackend| BR["_BACKENDS dict"]
```

**Security controls** (enforced in `shared/plugins.py`):
- Directory must be owned by current user (`st_uid == os.getuid()`)
- Directory must not be world-writable (`st_mode & 0o002 == 0`)
- Backend loader only (`strict_files=True`): each plugin file must be owned by
  the current user, not world-writable, and not a symlink. Extractor source
  plugins may be symlinks.
- Files starting with `_` are skipped
- Load errors are caught and logged (no crash)

Built-in agent backends (`kiro`, `claude`, and `openai`) are imported lazily
by `cve_agent.backend._ensure_builtin_backends()`. `AIBackend.configure()` is
a concrete no-op compatibility hook: built-ins can validate backend-specific
CLI/environment settings without changing the stable `run_session()` plugin
signature or requiring existing external backends to add a method.

Runtime instruction assembly reads the backend-neutral packaged
`AGENT_INSTRUCTIONS.md` and prepends exactly one backend tool preamble. The
stable XDG copy remains Kiro-specific because kiro-cli consumes it through a
static `file://` prompt; Claude and native sessions never reuse that prefixed
copy. Shared shell examples are authoritative only when the selected preamble
advertises a shell. The native preamble instead maps the workflow to typed
file/Git/build/`finish` calls and trusted commit/conclusion creation.

`OpenAIConfig` resolves CLI values before `CVE_AGENT_OPENAI_*` variables, then
the limited standard fallback (`OPENAI_BASE_URL`) and local defaults. The model
has no default and never falls back to `OPENAI_MODEL`; the key setting names an
environment variable and never contains the credential. Loopback HTTP is
allowed, non-loopback endpoints require explicit remote consent, and remote
HTTP requires a second explicit insecure-transport consent. URL validation
rejects credentials, redirects are disabled, loopback HTTP bypasses ambient
proxy variables, and setup/parser construction does not probe the network.

The native backend's filesystem runtime is a separate host-side security
boundary. It uses canonical authorized roots, exact normalized write scope,
descriptor-relative traversal, `O_NOFOLLOW` where available, pre-operation
reauthorization, nonblocking regular-file opens, Unicode/case-folded `.git`
rejection, single-link enforcement, and atomic same-directory replacement. The existing Git
scope hook remains an independent later defense; the file tools do not rely
on it and expose no shell or subprocess surface.

The native typed Git runtime shares that dispatcher and build-relevant mutation
generation.
It maps named operations to host-built argv, runs a fixed `git` executable
with `shell=False`, removes proxy/SSH credentials and unsafe workspace PATH
entries from the filtered environment, disables pagers/editors/external diff,
literalizes pathspecs, and bounds both pipes under the session deadline.
Writable operands are descriptor-reauthorized exact members of
`allowed_files`. Cherry-pick preflight resolves one commit, requires a clean
tracked state, enumerates root/rename/copy/add/delete paths, and rejects
out-of-scope, symlink, or gitlink changes before the first mutation. Continue
also refuses staged paths not changed by the active commit; the existing scope
hook and post-session check remain defense in depth.
Typed commit and amend operations stage only explicitly named authorized paths,
refuse any other staged content or unresolved operation, and constrain the Git
commit itself with literal `--only -- <paths>` operands. Follow-up messages are
bounded and carried through a protected Git-internal file; amend defaults to
fixed `--no-edit`. Host checks verify that every resulting commit path and mode
remains permitted.

`OpenAIHostToolRuntime` composes those file and Git boundaries with a single
injectable monotonic `SessionDeadline`. The build operation has no model
arguments: host code derives the validated recipe and runs exactly
`devtool build <recipe>` in a new process session with a filtered environment.
Output is drained while at most 16 MiB is streamed to an atomically replaced,
single-link mode-`0600` trusted log; only a bounded tail is returned. Timeout
sends `SIGTERM`, then bounded-grace `SIGKILL`, to the whole process group and
always reaps the leader. A successful build records the current build-relevant
mutation generation; every later file edit or standalone stage/unstage/remove
or cherry-pick mutation makes that validation stale. Commit and amend only
record already-built content and therefore report a durable mutation without
advancing that generation.

Terminal state is likewise host-owned. `finish(done)` requires no active Git
operation or conflicts, a clean index/worktree, in-scope durable changes, and
a successful current-generation build. `finish(not_applicable)` and
`finish(needs_human)` additionally require the original HEAD and a clean
workspace, then atomically create the orchestrator-compatible conclusion from
a descriptor-anchored trusted directory. Generic file tools reject every
`conclusion.json` mutation. Interactive sessions prompt for file/Git mutation,
build, and terminal side effects; inspection never prompts and non-TTY/EOF
fails closed.

The native HTTP boundary is isolated in `OpenAIChatCompletionsClient`. It
serializes only the portable non-streaming fields (`model`, `messages`,
`stream`, `max_tokens`, plus `tools` and `tool_choice=auto` when tools exist),
builds headers from trusted configuration, and reads decoded response chunks
under hard byte/depth/node limits without calling unbounded `Response.json()`.
Explicit immutable types retain assistant text, finish reason, optional usage,
and multiple function calls; raw argument strings are not dispatched or
semantically trusted. For Ollama compatibility, object-valued arguments are
canonicalized to bounded JSON and marked on the returned call.

This is a model-endpoint integration, not another agent-runtime integration.
Its portable contract is non-streaming `POST <api-root>/chat/completions` with
`messages`, function `tools`, assistant `tool_calls`, and call IDs echoed by
`role: tool` messages. `/models`, Responses API state, streaming,
provider-specific reasoning controls, multimodal input, and arbitrary tools
are intentionally outside the first contract.

Connection failures, HTTP 429, and HTTP 502/503/504 have a small bounded
retry path. HTTP 500 and ordinary 4xx failures do not retry. Attempt timeouts,
backoff, and capped delta-seconds `Retry-After` values all consume the same
`SessionDeadline` as host tools. Responses are closed on every path, secrets
are absent from typed transport events, and bounded HTTP error snippets redact
the configured credential and bearer values through one shared native
redaction policy. Tool arguments containing the configured credential are
refused before action so an endpoint-echoed key cannot enter source mutations
or trusted conclusion artifacts.

`OpenAIAgentLoop` builds the conversation from a trusted system message
(native tool preamble plus shared instructions) and the existing guarded
session prompt. Every validated assistant message is appended before its tool
results. Function arguments undergo a second strict bounded JSON decode, calls
execute sequentially, and each result message uses the exact `tool_call_id`.
Malformed/replayed/unknown/policy-denied calls become structured errors; there
is no command or shell fallback. A successful host-terminal result stops the
batch immediately. To prevent post-terminal side effects, any response placing
`finish` before another call has its entire batch rejected without execution.

The loop independently caps model turns, total tool calls, calls per response,
consecutive nonprogress, conversation bytes (through the client), and the
shared deadline. Distinct successful inspection, mutation, build attempt, or
new terminal correction counts as progress. A text-only stop receives one
concise corrective user message; a second text-only stop is unresolved.
`length`, `content_filter`, and unknown finish reasons never execute calls or
resolve the session.

Every native session requires a descriptor-anchored mode-`0600` JSONL
transcript under the trusted agent directory. Bounded events cover start,
model/HTTP requests and retries, assistant responses, tool requests/results,
interactive approvals, terminal state, timeout/error, and end. API-key values
and bearer forms are redacted, source/build payloads are represented only by
bounded metadata, and an audit creation/write/flush failure ends unresolved.
Expected client/tool failures are converted to stable session results so the
outer guarded session still removes hooks, reverts unauthorized changes, and
writes its scope audit. Cleanup steps run independently even when the backend
or hook removal raises. The orchestrator consumes conclusions or continues the
corrector only when the guarded session reports a verified resolved result.

Unresolved native results carry a bounded credential-free `failure_reason`.
The guarded session prints that guidance and the exact transcript path; it
never prints raw transport exceptions or server response bodies. Connection,
authentication, missing endpoint/model, incompatible schema, text-only model
stops, turn/tool limits, and deadline exhaustion each have distinct operator
guidance naming the relevant CLI/environment controls.

## Agent Result Pipeline

Beyond the resolution loop, the agent wraps each CVE attempt in host-owned
checks. Each has a user doc under `docs/`.

```mermaid
graph LR
    H["corrector handoff<br/>(validated before any provider call)"] --> P["repository preflight<br/>(preflight.json)"]
    P --> S["AI session<br/>(scope hook + typed tools)"]
    S --> B["corrector build/ptest"]
    B --> V["semantic validation<br/>(reference-manifest.json)"]
    V --> R["result.json + artifacts"]
```

| Stage | Module | Contract |
|-------|--------|----------|
| Handoff | `shared/handoff.py`, `cve_corrector/handoff.py`, `cve_agent/handoff.py` | Versioned manifest binding CVE, workspace, commit/tree identities, allowed paths. Failure produces a stable `HANDOFF_*` code with zero provider calls |
| Patch transfer | `cve_corrector/transfer.py` | Anchored cross-layout path mapping; failures roll back and emit `TRANSFER_*` codes |
| Preflight | `cve_agent/openai_preflight.py` | Read-only repository capture, rechecked immediately before backend handoff |
| Progress budgets | `cve_agent/openai_progress.py` | Progress judged from validated tool args and host results, not model prose |
| Semantic gate | `cve_agent/semantic_validation.py` | Ladder `verified` > `equivalent` > `plausible_needs_review` > `divergent` > `rejected`, plus `not_evaluated`. `--security-gate` sets the minimum for release success (default `equivalent`) |
| Outcome | `cve_agent/result.py` | Schema v2: independent `workflow_status`, `build_status`, `security_status`, plus `failure_class` |
| Artifacts | `cve_agent/artifacts.py` | Per-attempt mode-`0700` directory, hashed manifest, redacted transcript |

Build success alone never implies security equivalence: a completed workflow
starts at `security_status = not_evaluated`.

## State Management

The corrector uses a serializable `WorkflowState` dataclass persisted as JSON:

```mermaid
stateDiagram-v2
    [*] --> setup_workspace
    setup_workspace --> cherry_pick
    cherry_pick --> build : success
    cherry_pick --> CONFLICT : conflict
    build --> ptest : success
    build --> BUILD_ERROR : failure
    ptest --> finish : success
    ptest --> PTEST_ERROR : failure
    finish --> [*]
    CONFLICT --> [*] : exit 1
    BUILD_ERROR --> [*] : exit 4
    PTEST_ERROR --> [*] : exit 3
```

State files are written atomically (`tempfile` + `os.replace`) to the build directory's state dir.

## Security Architecture

| Boundary | Mechanism |
|----------|-----------|
| Git subprocess env | `GIT_ENV_ALLOWLIST` — only safe vars passed through |
| Plugin loading | Ownership + permission checks before `exec_module` |
| AI file scope | Pre-commit hook restricts which files AI can modify |
| Secrets | Never passed to git env; `GITHUB_TOKEN` used only in HTTP requests |
| Atomic writes | State files use `tempfile` + `os.replace` to prevent corruption |
| Native build | Fixed argv, filtered environment, protected log, process-group deadline |
| Native terminal state | Host invariants plus trusted atomic conclusion artifacts |
| Native interactive side effects | Injectable approval gate; EOF/non-TTY denies |

## Configuration Hierarchy

```mermaid
graph TD
    ENV["Environment Variables"]
    CLI["CLI Arguments"]
    CFG["config.json"]
    XDG["XDG Base Dirs"]
    CLI -->|highest priority| FINAL["Effective Config"]
    ENV --> FINAL
    CFG --> FINAL
    XDG -->|defaults| FINAL
```

Priority: CLI args > environment variables > config.json > XDG defaults.

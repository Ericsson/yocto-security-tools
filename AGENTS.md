<!-- SPDX-License-Identifier: MIT -->
# AGENTS.md

> AI assistant guide for yocto-security-tools. Start here to navigate the codebase.

## Directory Map

```
├── shared/                      # Leaf module — no upward deps
│   ├── exit_codes.py            # Exit codes 0–17 (single source of truth)
│   ├── paths.py                 # XDG Base Directory paths (data_dir, cache_dir)
│   ├── json_cache.py            # Gzip-compressed JSON cache (atomic writes)
│   ├── atomic.py                # Atomic text/bytes file writes (temp sibling + os.replace)
│   ├── git_runner.py            # Shared git/subprocess helpers (run_capture, run_git_stdout)
│   ├── handoff.py               # Corrector-to-agent repository state contract
│   ├── patch.py                 # Shared patch metadata and format-patch helpers
│   ├── plugins.py               # load_plugins(): extra/ *.py auto-discovery with
│   │                            # dir ownership/world-writable checks (+ per-file for backends)
│   └── url_parser.py            # URL → commit hash/PR extraction
├── cve_metadata_extractor/      # Tool 1: find fix commits
│   ├── sources.py               # CveSource base + SOURCE_REGISTRY; plugin loading via shared/plugins.py
│   ├── cve_sources.py           # Input loading (cve-summary.json, VEX)
│   ├── oe_status.py             # Check CVE status in OE branches
│   ├── debian.py / osv.py / cvelistv5.py / uct.py  # Data sources
│   │                            # (uct.py = Ubuntu CVE Tracker local clone, default-on)
│   └── config.json              # Public URLs (override via CVE_EXTRACTOR_CONFIG)
├── cve_oe_backport/             # Standalone OE patch + bbappend generator
│   ├── backport.py              # Cache/metadata inputs, shared patch annotation, layer output
│   └── __main__.py              # cve-oe-backport module entry point
├── cve_corrector/               # Tool 2: apply patches via devtool
│   ├── workflow.py              # Main state machine (largest file)
│   ├── state.py                 # WorkflowState + exception hierarchy
│   ├── cherry_pick.py           # Cherry-pick strategies (single, series, least-conflict)
│   ├── transfer.py              # Verified cross-layout patch transfer
│   ├── handoff.py               # Trusted repository handoff producer
│   ├── blame.py                 # Vulnerability origin analysis
│   └── git_ops.py / bitbake_ops.py / recipe_ops.py / patch_ops.py
├── cve_agent/                   # Tool 3: AI orchestration
│   ├── orchestrator.py          # Resolution loop (run corrector → AI → retry)
│   ├── session.py               # Guarded sessions (file-scope enforcement)
│   ├── backend.py               # AIBackend interface + backend registry
│   ├── kiro_backend.py          # KiroBackend (drives `kiro-cli`, default)
│   ├── kiro_stream.py           # Console rendering of kiro-cli stream-json events
│   ├── claude_backend.py        # ClaudeBackend (drives the `claude` CLI)
│   ├── openai_backend.py        # Native OpenAI-compatible backend and config
│   ├── openai_client.py         # Bounded Chat Completions transport
│   ├── openai_console.py        # Terse live stdout mirror of streamed transcript events
│   ├── openai_{tools,git_tools,host_tools,loop}.py  # Typed agent runtime
│   ├── result.py                # Versioned workflow/build/security outcomes
│   ├── artifacts.py             # Durable per-attempt audit artifacts
│   ├── semantic_validation.py   # Offline security-equivalence gate
│   ├── context.py / knowledge.py / review.py
│   ├── commit_notes.py          # Length budget for the AI's `Conflicts
│   │                            # Resolved:` notes (commit-msg hook + gate)
│   ├── AGENT_INSTRUCTIONS.md    # Phase-independent core AI system prompt
│   └── instructions/           # Per-phase workflow fragments embedded into
│                               # context.md by exit code (conflict/build/ptest)
├── extra/                       # Plugin directory (.gitignore'd .py files)
├── docs/                        # Per-tool and per-feature user docs
├── fuzz/ , tools/               # ClusterFuzzLite targets; benchmark plotting scripts
└── tests/{agent,backport,corrector,extractor,shared,benchmark,integration}/
    └── benchmark/                # cve-agent model benchmark (see its own README.md)
        ├── run_benchmark.sh      # Orchestrator: fixed CVE roster x models, then AI judge
        ├── bench_lib.py          # Pure-Python helpers (tiering, cost weight, judge call)
        ├── benchmark-roster.json # Committed default resolution roster, 6 CVEs (--roster default)
        ├── benchmark-roster-balanced.json  # Committed 8-CVE resolution roster, 3/2/3 (--roster balanced)
        ├── benchmark-roster-extended.json  # Committed 20-CVE resolution roster superset (--roster extended)
        └── benchmark-roster-clean-apply.json  # Committed 6-CVE no-conflict roster, separate schema (--roster clean-apply)
```

## Key Abstractions

| Abstraction | File | Register Via |
|-------------|------|-------------|
| `CveSource` | `cve_metadata_extractor/sources.py` | `SOURCE_REGISTRY.append(instance)` |
| `AIBackend` | `cve_agent/backend.py` | `register_backend(instance)` |
| `WorkflowState` | `cve_corrector/state.py` | Created by `initialize_cve_workflow()` |
| Exit codes | `shared/exit_codes.py` | Import constants directly |

## Architecture Invariants

1. **Plugin = new file only** — drop `.py` in `extra/`, never modify existing code
2. **Process isolation** — agent invokes corrector via `subprocess.run([python, -m, cve_corrector])`
3. **Acyclic deps** — shared ← extractor ← backport; backport, corrector, and agent also depend directly on shared
4. **No internal deps** — only `requests` + `packaging` from PyPI
5. **Public URLs only** — config.json points to github.com, salsa.debian.org, api.osv.dev

## Tool Pipeline

```
cve-metadata-extractor → cve-corrector → cve-agent
(find fix commits)       (apply patches)   (resolve conflicts with AI)
```

Each tool works independently. Chain via `--cve-info cve-metadata.json`.

## Recoverable vs Unrecoverable Exit Codes

- **Recoverable** (agent retries with AI): 1 (conflict), 3 (ptest), 4 (build)
- **Unrecoverable** (immediate fail): 2, 5–12, 16, 17

## Environment Variables

| Variable | Purpose |
|----------|---------|
| `CVE_EXTRA_SOURCES_DIR` | Override plugin dir for extractor |
| `CVE_EXTRA_BACKENDS_DIR` | Override plugin dir for agent backends |
| `CVE_EXTRACTOR_CONFIG` | Override config.json path |
| `CVE_TOOLS_DATA_DIR` | Override XDG data directory |
| `CVE_TOOLS_CACHE_DIR` | Override XDG cache directory |
| `CVE_AGENT_KIRO_ENGINE` | Pin the kiro-cli engine (`v2`/`v3`) for the kiro backend |
| `CVE_AGENT_OPENAI_*` | Configure the native OpenAI-compatible backend |
| `OPENAI_BASE_URL` | Standard fallback API root for the native backend |
| `OPENAI_API_KEY` | Default optional native-backend API key variable |
| `GITHUB_TOKEN` | GitHub API (PR metadata) |
| `OPENEMBEDDED_TOKEN` | OE mailing list API |
| `BBPATH` | Required for corrector/agent (Yocto build env) |

## CI & Quality Gates

- **Pre-commit**: ruff (lint+format) + mypy
- **CI matrix**: Python 3.11–3.15 on ubuntu-latest (required)
- **Pipeline**: ruff check → mypy → pytest --cov (threshold: 65%)
- **Ruff rules**: E, F, W, I, UP, B, SIM (line-length 100, E501 ignored)
- **Mypy config**: check_untyped_defs=true, ignore_missing_imports=true, target py3.11

### Run CI Locally Before Committing

Before creating or amending any commit, run the full CI pipeline locally:

```sh
ruff check .
mypy cve_agent cve_corrector cve_metadata_extractor cve_oe_backport shared
pytest --cov --cov-report=term-missing
```

All three must pass. Do not commit with lint errors, type errors, or failing tests.

## Detailed Documentation

See `.agents/summary/` for:
- [architecture.md](.agents/summary/architecture.md) — dependency graph, process isolation, plugin system
- [components.md](.agents/summary/components.md) — per-file responsibilities
- [interfaces.md](.agents/summary/interfaces.md) — plugin APIs, CLI flags, env vars
- [data_models.md](.agents/summary/data_models.md) — data structures, exit codes, JSON schemas
- [workflows.md](.agents/summary/workflows.md) — state machines, orchestration sequences

## Custom Instructions
<!-- This section is for human and agent-maintained operational knowledge.
     Add repo-specific conventions, gotchas, and workflow rules here.
     This section is preserved exactly as-is when re-running codebase-summary. -->

### Bug Fixes Require Tests

Every bug fix **must** include a pytest that:
1. Reproduces the bug (fails without the fix)
2. Passes with the fix applied

Place tests in `tests/<component>/` matching the module being fixed.

### Minimize Dependencies

- Runtime deps are limited to `requests` and `packaging` — do not add more
  without explicit approval
- Use the Python standard library wherever possible
- Never add a dependency for something achievable in <20 lines of code
- Dev dependencies (`pytest`, `mypy`, `ruff`) are acceptable but keep them minimal

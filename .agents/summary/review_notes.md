# Review Notes

_Last verified against source (second pass covered architecture, interfaces, data_models, workflows): `pyproject.toml` (version 1.5, `requires-python>=3.11`,
ruff `target-version = "py311"`, coverage `fail_under=65`), `.github/workflows/ci.yml`
(Python 3.11–3.15, all required), and `.pre-commit-config.yaml`._

## Consistency Check

### ✅ Passed

| Check | Status |
|-------|--------|
| Exit codes consistent across data_models.md, interfaces.md, workflows.md | ✅ All reference shared/exit_codes.py as source of truth |
| Package dependency direction consistent (architecture.md ↔ components.md) | ✅ Both show shared←extractor, shared←corrector, shared←agent |
| CLI flags in interfaces.md match actual argparse in __main__.py modules | ✅ Re-verified against `--help` output in the second pass |
| Plugin registration patterns consistent (interfaces.md ↔ architecture.md) | ✅ SOURCE_REGISTRY.append() and register_backend() documented identically |
| File format schemas (interfaces.md ↔ data_models.md) | ✅ No contradictions |
| Environment variables listed consistently across files | ✅ Same set in interfaces.md and codebase_info.md |
| Version, Python support, coverage threshold, CI matrix | ✅ Fixed this pass — see "Corrected This Pass" below |
| Ubuntu CVE source description (`uct.py`, default-on local clone) | ✅ Verified against source |

### Corrected This Pass

The following factual drift was found against source and corrected in
`codebase_info.md`, `dependencies.md`, `components.md`, `interfaces.md`,
`architecture.md`, and `workflows.md`:

| Item | Was | Now |
|------|-----|-----|
| Project version | 1.2 | 1.5 (`pyproject.toml`) |
| Python support | 3.10+ | `>=3.11` (`requires-python`) |
| CI matrix | 3.10–3.14 + 3.15-dev experimental | 3.11–3.15, all required |
| mypy / ruff targets | 3.10 / py39 | 3.11 / py311 |
| `requests` minimum | 2.28 | 2.33.0 |
| Pre-commit ruff | v0.15.14 | v0.17.6; gitleaks, shellcheck, pylint hooks listed |
| `interfaces.md` CLI blocks | Stale flags (`--config`, `--no-nvd` omitted, no `--edit`/`--manual`/`--premirror`/etc.) | Regenerated from each tool's `--help`; added `cve-oe-backport` CLI |
| `interfaces.md` native tools | Missing `read_file_range`, `replace_lines`, `apply_patch_hunks`, `git_conflict_regions`, `revert_to_baseline`, `build_recipe clean` | Added |
| `interfaces.md` `SessionResult` / env vars | Missing `credits`, `outcome`, `verify()`, profiles, several `CVE_AGENT_*` vars | Added |
| `data_models.md` | `WorkflowState`, `WorkflowConfig`, `AgentConfig`, `CveResult`, `OpenAIConfig` fields out of date; no `ResultOutcome`; exceptions missing | Updated against source |
| `architecture.md` | No handoff / preflight / semantic gate / result schema; exit codes 16, 17 absent | Added "Agent Result Pipeline" section |
| `workflows.md` | Nonexistent `--check-oe-status`, `--continue-on-error`, `--max-total-attempts`; no OE backport flow | Corrected; added OE Backport Workflow |
| Undocumented modules | `interdiff.py`, `kiro_stream.py`, `metrics.py`, `fuzz/`, `tools/` | Added to components.md |
| `cve_metadata_extractor/uct.py` | Undocumented | Added — default-on Ubuntu CVE Tracker local clone (`is_enabled` returns `not args.no_uct`) |
| `--no-uct` flag | Missing from interfaces.md | Added |

### ⚠️ Minor Notes

| Item | Note |
|------|------|
| `_AttemptOutcome` enum in orchestrator.py | Internal enum not documented in data_models.md (intentional — private implementation detail) |
| `Version` class in cve_corrector/version.py | Custom PEP 440 implementation not detailed in data_models.md (simple utility, not a domain model) |
| AGENTS.md vs pre-commit mypy scope | The CI command in AGENTS.md omitted `cve_oe_backport`; now aligned with `ci.yml` and pre-commit |

## Completeness Check

### ✅ Well-Covered Areas

- All 4 source packages documented with per-file responsibilities, including all `cve_metadata_extractor` sources (debian, osv, cvelistv5/NVD, uct)
- Plugin interfaces fully specified with registration patterns
- State machine and orchestration loop documented with diagrams
- Exit code semantics and categorization (recoverable vs unrecoverable)
- Security model (env filtering, plugin ownership checks, scope hooks)
- JSON schemas for all inter-process data formats
- CI/CD pipeline and pre-commit configuration
- Native OpenAI-compatible backend (`openai_*` modules) — configuration, HTTP client, typed tools, host runtime, transcript/audit

### ⚠️ Areas With Limited Detail

| Area | Gap | Recommendation |
|------|-----|----------------|
| Integration tests | Shell-based tests (`test_cve_corrector.sh`) not documented in detail | Add section to workflows.md if integration test authoring becomes common |
| Debian source extraction | Complex multi-step process (tar download, patch matching, DSA parsing) | Consider expanding components.md entry for debian.py |
| Monorepo detection | `detect_monorepo_subproject()` logic not explained | Add to workflows.md if monorepo support questions arise |
| Agent instruction prompt | AGENT_INSTRUCTIONS.md content not summarized | Intentional — the file is self-documenting and consumed directly by AI |
| Error recovery paths | Specific retry behavior per exit code not fully enumerated | Could add a table to workflows.md mapping exit code → agent behavior |
| `extra/` symlink workflow | How to set up private plugin repos via symlinks | Covered in extra/README.md; could cross-reference from interfaces.md |

### 🔍 Language/Framework Gaps

| Gap | Reason |
|-----|--------|
| No API documentation (Sphinx/autodoc) | Project uses docstrings but no generated API docs |
| No architecture decision records (ADRs) | Design decisions are implicit in code structure |
| No changelog automation for content (version bump is automated, but changelog text is manual) | CHANGELOG.md exists but appears manually maintained |

## Recommendations

1. **High priority**: None — documentation now reflects verified current facts (version, Python support, coverage, CI, all CVE sources) for all critical paths.
2. **Medium priority** (status: both addressed):
   - ✅ Added an exit-code → agent-action → retry-behavior table to `workflows.md` (verified against `cve_agent/orchestrator.py`: `_run_cve_pipeline`, `_resolution_loop`, `_run_single_resolution_attempt`, `_handle_escalation`).
   - ✅ Aligned `[tool.ruff] target-version` with `requires-python` (`py39` → `py310`, commit `334b0ca`). Applied `ruff check --fix .` for the resulting `UP045`/`UP035` (325 occurrences: `Optional[X]` → `X | None`, deprecated `typing` imports), then hand-reviewed and fixed all 19 `B905` (`zip()` missing `strict=`) call sites individually rather than applying one blanket value — `strict=False` where lists are deliberately uneven (suffix-matching, sliding pairs), `strict=True` where a length mismatch would indicate a real bug (fixed-width schemas, matplotlib artist collections paired with their source data). Full CI verified green: `ruff check .`, `mypy`, and `pytest --cov` (counts at the time of that commit).
3. **Low priority**: Document the Debian extraction pipeline in more detail if contributors work on that module.
4. **Optional**: Consider generating Sphinx API docs from docstrings for public interfaces.

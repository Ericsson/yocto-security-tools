<!-- SPDX-License-Identifier: MIT -->
# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- **cve-agent**: AI provenance is now recorded with the Yocto Project's
  `AI-Generated: <agent>:<model>` trailer instead of `Assisted-by:`. The native
  OpenAI-compatible backend names its harness, `yocto-security-tools`, as the
  agent.
- **cve-corrector**: The meta-layer commit message now carries the
  `AI-Generated:` trailer found in the new patches, not only the patches
  themselves.
### Fixed

- **cve-agent**: `git_amend` with `message_mode=no_edit` now leaves the
  `AI-Generated:` trailer on the commit. Before, a repair of the corrector's
  clean cherry-pick kept the message unchanged, so a patch the model had
  rewritten carried no mark of it.
- **cve-corrector**: When every fix commit is already an ancestor of HEAD (the
  version already ships it, or the metadata names the wrong commit), the
  failure now says so instead of "Every candidate commit is a merge commit
  requiring an explicit --mainline-parent". The CVE still fails: only a human
  can tell which of the two it is.

## [1.4] - 2026-12-08

### Changed

- **cve-agent**: The `yocto-cve-backport` and `yocto-cve-backport-interactive`
  Kiro agents are migrated to the Kiro CLI V3 format (category-tag `tools`,
  capability-based `permissions.rules`), keeping the V2 fields so both
  harnesses load them. The packaged copies in `cve_agent/agents/` are synced
  with `.kiro/agents/` (a test enforces it) and the checkout prompt path is now
  relative to the agent file.
- **cve-agent**: The kiro backend logs which kiro-cli engine (V2/V3) a session
  runs on, and `CVE_AGENT_KIRO_ENGINE=v2|v3` pins it via `--agent-engine`.
- **cve-agent**: Headless kiro sessions use kiro-cli's `stream-json` output
  when available and render it in the V2 engine's text format (each command
  and its output, file reads, line-numbered edit diffs, per-tool timings, the
  reply and the credits line), plus the model's reasoning; the V3 text output
  showed only the tool name. Credits are read from the stream, so they are
  reported on V3 again.
- **cve-agent**: The kiro tool preamble describes the file and command tools
  by role instead of naming V2-era tools (`fs_read`/`fs_write`/
  `execute_bash`); on an engine with other names the model could decide its
  instructions did not apply.

- **build**: Python 3.15 joins the required CI matrix and Python 3.10 (EOL)
  is dropped: `requires-python` is now `>=3.11`, and ruff and mypy target 3.11.
- **cve-agent**, **cve-corrector**: The `(str, Enum)` classes are now
  `enum.StrEnum`. `ResultOutcome.from_dict()` validates that the workflow,
  build and security statuses are strings and raises `ResultSchemaError`
  otherwise.
- **cve-corrector**: A merge fix commit without a mainline parent is refused
  with `MERGE_MAINLINE_REQUIRED`, which names `--mainline-parent N` or
  `mainline_parent` in the CVE metadata and lists each parent with the number
  of files the merge changes against it. The corrector still never picks one.
- **cve-corrector**: `find_mirror_repo` prefers a complete mirror over a
  partial clone (promisor remote), which cannot serve a fetch; `hostapd` is
  aliased to `hostap`.
- **cve-agent**: A failed provider reply now records `finish_reason`, token
  counts, response size and the shape of its reasoning (length, tool markup,
  repetition, never the text) in `provider-primary.json`. A failed build keeps
  its exit status, timeout flag, log path and the last 3 KiB of output in
  `build-summary.json` and the `build_completed` event.
- **cve-agent**: Denying an absolute path inside the repository now names the
  repository-relative path to use.
- **tools**: `plot_corrector_results.py` splits failures into pre-existing,
  tool and AI families and takes `--judge-csv` to split the review family by
  judge verdict; `plot_source_distribution.py` treats `oe_patch` sources as
  public and takes `--internal` to anonymize internal sources.

### Added

- **cve-metadata-extractor**: `--reprocess-existing` re-runs every enabled
  source for all CVEs already in `--output` and merges the results back, with
  no `--yocto-summary`/`--cve-id` needed. Use it to backfill a newly added
  source or plugin, or to rebuild from local clones and caches without the
  original CVE list. It exits with the metadata-error code, before any source
  setup, if the output file is missing or empty.
- **ci**: ClusterFuzzLite fuzzing (atheris targets in `fuzz/` for the URL,
  patch and commit-note parsers) on PRs and weekly.
- **benchmark**: `judge_campaign.py` judges the review-required rows of a
  bulk run from files alone, and takes `--status`, `--cve-list`,
  `--output-dir` and `--judge-max-output-tokens`; a truncated or empty judge
  reply is retried instead of aborting. `run_benchmark.sh --resume DIR
  --add-models` appends models to an existing run, and `claude-opus-5.5` is
  registered (full tier only).
- **tools**: `plot_judge_results`, `plot_judge_agreement`,
  `plot_model_judge_comparison` and `plot_model_outcome_comparison`, plus
  `tests/integration/compare_campaigns.py` to seed, judge and plot a
  two-model comparison.
- **integration**: `--agent-only` skips the corrector attempt and goes
  straight to cve-agent; `discover_cves_from_layers.py --mirror-dir` orders a
  roster chain by `SRC_URI` and upstream history.

### Fixed

- **cve-agent**: The installed kiro agents no longer use an absolute
  `file://` prompt, which kiro-cli's V3 engine rejects ("Absolute file://
  URIs are not allowed in agent prompts"), silently falling back to the
  default agent and its permissions so headless tool calls were denied. The
  prompt is now copied next to the agents and referenced relatively; older
  installs are replaced on the next run.
- **cve-metadata-extractor**: `--yocto-summary` now skips the kernel recipe of
  an sbom-cve-check report. That report names it after the recipe (e.g.
  `linux-yocto`) and lists `linux_kernel` only in `products`, so every kernel
  CVE was processed.

- **shared**: `extract_commit_hash` and `deduce_repo_url` no longer raise
  `ValueError` on a malformed URL such as an unclosed IPv6 bracket
  (`http://[x/commit/...`); they return `None`. Found by fuzzing.
- **cve-corrector**: A fix commit that is only a release/version bump (e.g.
  OSV recording "Version bump to 6.1.0" because the advisory links only the
  release tag) is no longer used by the applicability check. Previously,
  blaming its `configure.ac` change found the *previous* bump (6.1.0rc1), and
  a vulnerable recipe (strongswan 5.9.14, CVE-2026-78135) was wrongly marked
  not affected with a `CVE_STATUS`. Such commits are now ignored by the origin
  check, and if every fix commit is a version bump the corrector exits with a
  metadata error asking for the real fix (`--fix-url`) instead of skipping
  the CVE or backporting a version change.
- **cve-metadata-extractor**: merging into an existing entry no longer drops
  keys the new run did not regenerate (for example `upstream_status` or
  `downloaded_patches`).
- **cve-corrector**: With `--bbappend`, a layer that ships the selected
  recipe version itself (e.g. `foo_1.0.bb` and `foo_2.0.bb` side by side,
  picked with `PREFERRED_VERSION`) now gets the fix in that version's own
  `foo_<PV>.bbappend` and `${BP}` patch directory. Previously it could land
  in a `foo_%.bbappend` shared by every version, overwrite another
  version's patch of the same name, or replace an existing
  `foo_<PV>.bbappend` with devtool's renamed wildcard bbappend.
- **cve-corrector**: A recipe that tracks a stable branch now starts its CVE
  branch at `devtool-base` instead of the bare release tag, so recipe patches
  written against the newer source apply (binutils 2.42 failed with a
  libtool version mismatch).
- **cve-corrector**: A fix's own files that `.gitignore` matches (e.g. vim's
  `*.swp` samples) are staged with `-f`, and a staging failure now includes
  git's stderr.
- **cve-agent**: A typed `TRANSFER_*`/`HANDOFF_*` failure from the
  `--continue` run is now classified instead of leaving an unknown class and
  blank failure code.
- **cve-agent**: `--verify-backend` strips ANSI sequences and control
  characters from the reply, which kiro-cli's bell broke for every kiro model.
- **shared**: A retry handoff resets submodules of submodules, fixing
  `HANDOFF_RETRY_SCOPE_DRIFT` (gnutls). `deduce_repo_url` reads a scheme-less
  `host/path` link as https so the canonical-fetch fallback works.
- **integration**: `fetch_mirrors.sh` now actually updates existing mirrors
  (explicit head/tag refspecs, with pruning) and converts partial clones to
  complete ones.
- **security**: `requests` is bumped to 2.33.0 (PYSEC-2026-2275) and later
  to 2.34.2 in the fuzz pins.

## [1.3] - 2026-10-21

### Added

- **cve-oe-backport**: New standalone module — copies a CVE patch from an
  existing OpenEmbedded repository clone into your layer and writes a
  version-specific `.bbappend`, using `oe-status-cache.json` and
  `cve-metadata.json` as inputs. Does not build or validate the result. See
  `docs/cve-oe-backport.md`.
- **cve-corrector**: Kirkstone support. Without `CVE_STATUS` (detected via
  `CVE_CHECK_STATUSMAP`), the existing-status check reads `CVE_CHECK_IGNORE`
  and not-applicable results are written as `CVE_CHECK_IGNORE += "<id>"` with
  a reason comment. Newer releases are unchanged.
- **cve-corrector**: bbappends written by `devtool` are moved to where the
  layer expects them: an existing bbappend for the recipe, the layer's
  `BBFILES_DYNAMIC` layout (e.g. meta-lts-collab `meta-core/`), or
  `--bbappend-dir`.
- **cve-corrector**: Missing tarball-only files are copied into initialised
  submodules before cherry-pick, not just into the superproject — a release
  tarball's vendored submodule (e.g. python3-aiohttp's vendored llhttp) can
  ship generated output the submodule's own history ignores; writes are
  confined inside the submodule, never overwrite, and are recorded in the
  submodule's local `info/exclude` so cherry-picks stay unblocked.
- **cve-corrector**: `--fix-url` series resolution is re-checked against the
  workspace after the canonical fetch completes, so an unattributed
  (`url: None`) rebase-artifact hash no longer blocks a fix whose real
  series already resolves fully once fetched from the canonical remote.
- **cve-metadata-extractor**: `--check-lts-collab` also searches
  meta-lts-collab during `--check-oe`.
- **cve-metadata-extractor**: References are tagged `is_poc: True` when a
  source (NVD, CVEList V5) marks them Exploit/PoC, additive to the existing
  reference shape.
- **cve-metadata-extractor**: `--check-oe` can run without
  `OPENEMBEDDED_TOKEN` — mailing-list lookups are skipped when the token is
  absent, and tokenless/authenticated results are cached separately.
- **cve-metadata-extractor**: Rerunning with an updated Yocto summary against
  the same output file now removes CVEs no longer selected by the summary,
  while preserving explicitly requested `--cve-id` selections.
- **cve-agent**: The native OpenAI backend nudges and retries a reasoning
  model's turn when it spends its whole output budget thinking and ends
  without content or a tool call — either a reasoning-only empty reply
  (`finish_reason` not `length`) or a true output-budget truncation
  (`finish_reason: length`), each retried up to twice per session with
  escalating correction wording so a temperature-0 request doesn't just
  repeat the same truncation.
- **cve-agent**: `build_recipe`'s optional `clean` flag appends devtool's own
  `-c` to the build command so the model can recover from a stale
  `do_configure` artifact left by an sstate-skipped build, capped at one
  clean rebuild per session.
- **cve-agent**: `AGENT_INSTRUCTIONS.md` documents two previously-unhandled
  conflict shapes in a dependent commit series: a version-bump/release
  commit between two real fixes, and a `sequence_paths`-trusted commit that
  turns out to conflict — both now direct the model to escalate the whole
  sequence instead of retrying a rejected call until timeout.
- **cve-agent**: A failing handoff validation or refresh now writes
  `handoff-failure.json` (phase, error code, manifest, and the facts the
  failing check computed) and `corrector-handoff-refreshed.json` after each
  refresh, giving a diagnosable record for failures that previously could
  only be guessed at from a deleted workspace.
- **docs**: `docs/cve-oe-backport.md`, `docs/result-status-slides.md`, and
  mentions of VEX / `sbom-cve-check` input formats.

### Changed

- **cve-agent**: A commit's changed-path scope check keeps only the
  destination of a detected copy (`diff-tree -M -C --find-copies-harder`);
  previously the untouched source of a near-copy (e.g. a new file copied
  from an existing one) counted as "changed" and the scope guard rejected
  an otherwise fully in-scope commit. Renames still report both paths.
- **cve-agent**: `refresh_repository_handoff` resets submodule worktrees
  back to the superproject-recorded commit before capturing state, matching
  the corrector's own handoff — a build that rewrites tracked files inside a
  submodule no longer fails the retry handoff as an unauthorized change.
  Untracked files (including tarball-only files copied into submodules) are
  left alone.
- **cve-agent**: Provider failures that are a property of the request or
  endpoint dialect (auth, model-not-found, tool/reasoning-protocol
  unsupported, truncated, malformed, response-too-large) escalate
  immediately in trust mode instead of spending `--max-retries` resending an
  identical temperature-0 request. Interactive runs still ask a human first;
  timeouts, rate limits, 5xx, and connection loss are unaffected.
- **cve-agent**: The resolution summary names the semantic-validation reason
  (status, reason code, and message) when the security gate rejects a
  passed build, instead of a generic "Resolved via `<backend>`" that hid why
  `SECURITY_REJECTED` happened.
- **cve-agent**: `STABLE_AGENT_INSTRUCTIONS`, written into the machine-global
  `~/.kiro/agents/*.json`, now resolves via a `CVE_TOOLS_DATA_DIR`-independent
  path so a run that overrides that variable (e.g. a per-CVE benchmark temp
  directory) no longer repoints every other `kiro-cli` invocation on the host
  at a throwaway path that is later deleted.
- **shared**: The handoff's index fingerprint hash streams `git ls-files`
  output directly into SHA-256 instead of buffering it through the generic
  size-capped text helper, fixing a crash on repositories whose tracked file
  listing exceeds the 8MB cap (e.g. qemu).
- **shared**: `url_parser` recognizes GitLab merge-request diff-view URLs
  scoped to one commit (`.../diffs?commit_id=<hash>`); the bare, unscoped
  diff view is still not treated as a single-commit reference.
- Routine dependency bumps: `step-security/harden-runner`,
  `github/codeql-action/*`, and other GitHub Actions in the `actions-deps`
  group.

### Fixed

- **cve-corrector**: Release tarballs whose vendored submodule ships a
  dangling `.git` gitfile (pointing at a `.git/modules/<name>` directory the
  tarball doesn't include) no longer abort the version checkout with "not a
  git repository" and silently stay on the devtool HEAD; the dangling
  gitfile is removed before checkout and the following submodule update
  recreates a valid one.
- **cve-corrector**: Submodule URLs are no longer swapped for a local
  `--mirror-dir` mirror that is a `--filter=tree:0` partial clone missing
  trees of the pinned commit, which previously broke `devtool`'s
  `git add -A` with "Could not read `<tree>`" and was misreported as a
  pre-existing build failure.
- **cve-corrector**: `prepare_cve_branch` prefers `devtool-base` over
  `main`/`master` when listing a recipe's own patches, fixing a git-SRC_URI
  recipe tracking a stable branch where the bitbake unpack's local `master`
  (upstream's default branch) made every stable-only upstream commit look
  like a recipe patch and conflict when replayed onto the release tag
  (libssh, exiv2, frr, luajit).
- **cve-corrector**: A fix chain made entirely of ambiguous merge commits
  (no `--mainline-parent`) now fails immediately with a clear `PatchError`
  instead of falling through to a generic conflict with no saved state,
  which previously made `cve-agent` burn a full session against a workspace
  with nothing to hand off (python3-ecdsa CVE-2026-33936, python3-twisted
  CVE-2026-42304).
- **cve-corrector**: `python3-django` is aliased to its `django` mirror in
  both mirror-lookup maps, fixing a permanently `FATAL` mirror check for any
  roster including it.
- **cve-corrector**: `find_mirror_repo` and `update_patches_with_metadata` no
  longer raise `TypeError` on an `oe_patch_header` entry whose `url` key is
  explicitly `None` (CVE-2025-13151, CVE-2024-52531).
- **cve-corrector**: Declared fix commits unresolved after `--tags` now fall
  back to a direct `git fetch <remote> <sha>` for commits that only exist on
  deleted/short-lived branches (libsoup, flatpak, editorconfig-core-c, frr);
  a stale `--mirror-dir` mirror now falls back to fetching from that
  mirror's own `origin` instead of refetching from itself, a structural
  no-op (avahi CVE-2024-52615); a stale/divergent local mirror no longer
  blocks an independently fully-resolved series (libdbi-perl
  CVE-2026-14380); registered submodules are reset before handoff capture so
  a stale gitlink isn't misclassified as out-of-scope (jq, coreutils); a
  tracked file regenerated by an autotools-brokensep pre-patch build is
  restored before cherry-pick so git doesn't refuse to start it (cups); and
  a pure file creation with no existing content on either side is written
  verbatim instead of failing the whole transfer on binary-content rejection
  (jasper).
- **cve-agent**: `semantic_validation` derives a missing reference-path
  mapping from Git evidence (byte-identical pre-fix blob, or Git's own
  rename/similarity detection) instead of rejecting a correct backport
  outright whenever the reference commit names a path the recipe's source
  tree doesn't have (python3-wheel, dropbear, libsoup, python3-certifi); a
  result whose only changed paths are unclassifiable is now sent for review
  instead of auto-rejected (imagemagick CVE-2026-25966, gzip CVE-2026-41991,
  thrift CVE-2026-43870); and renamed reference paths are anchored to the
  pre-fix baseline tag rather than the current (already-merged) index, which
  previously lost the pre-image evidence a clean rename-mapped pick needs
  (CVE-2026-24049 / python3-wheel).
- **cve-agent**: `refresh_repository_handoff`'s cleanup failures
  (`HandoffError`/`ArtifactError`) are classified into a normal failed
  `SessionResult` instead of crashing the whole process with a raw traceback
  (jq CVE-2026-40612).
- **cve-metadata-extractor**: Restored `debian`/`cvelistv5`/`nvd`/internal
  sources actually running — a prior fix to skip disabled sources'
  `setup()` filtered by `is_enabled()` before `setup()` ran, but these
  sources only know they're enabled after `setup()` populates state, so
  they were always excluded regardless of configuration; the "skip
  disabled" intent now lives inside each source's own `setup()`, and `nvd`
  no longer defaults to a clone path, keeping it opt-in.
- **tests/benchmark**: Judge diff is passed via a temp file instead of an
  argument string, avoiding `ARG_MAX` on large diffs; the judge's full
  reason is persisted as an artifact alongside the score.


## [1.2] - 2026-09-21

### Added

- **cve-agent**: Line-addressed conflict resolution tools —
  `git_conflict_regions` parses the merge markers in conflicted working-tree
  files and returns each region's exact line numbers plus byte-exact
  ours/base/theirs text (malformed markers are reported, not raised, and every
  region is bounded to stay under the model-visible result ceiling);
  `read_file_range` returns numbered lines with byte-exact whitespace, the file
  SHA-256, and a `next_line` continuation; and `replace_lines` edits an exact
  one-based line range guarded by that SHA-256 with no text-context
  requirement. Together they resolve a conflict in a handful of calls that
  previously took dozens of `search_text` probes to reconstruct indentation.
- **cve-agent**: `max_saturation_grace_turns` knob (`1`–`10`) exposing the
  reprieve for inspection-saturated turns as a CLI flag
  (`--openai-max-saturation-grace-turns`), env var
  (`CVE_AGENT_OPENAI_MAX_SATURATION_GRACE_TURNS`), and profile key, so a large
  conflict or a weaker model can be granted more turns before termination.
- **cve-agent**: `xhigh` reasoning-effort option for `--openai-reasoning-effort`,
  accepted alongside `none`/`low`/`medium`/`high`/`max` in config validation and
  profile parsing.
- **cve-agent**: Transient Ollama connection retries — `OllamaPreparationClient`
  now retries a connection blip or 502/503/504 up to four times with
  exponential backoff (0.5s/1s/2s, capped at 5s) and emits an
  `ollama_preparation_retry` transcript event per retry, instead of burning
  session-level retries on the first failed `/api/show` call.
- **tests/benchmark**: Per-CVE distribution chart (`cve_distribution.png`) —
  per-CVE average duration, average tool calls, and reference-equivalent rate
  pooled across every model that ran it, the transpose of the existing
  per-model charts.
- **tests/benchmark**: Local vs cloud-billed comparison chart
  (`local_vs_remote.png`) — duration plotted against reference-equivalent rate,
  marking locally hosted models (zero credit figures across every run) apart
  from cloud-billed ones to make the local-time-vs-credit trade visible.
- **docs**: Per-tool reference pages — `docs/README.md` index,
  `docs/cve-metadata-extractor.md`, `docs/cve-corrector.md`,
  `docs/cve-agent.md`, and `docs/configuration.md`, with all flag tables
  extracted from the actual argparse help and exit codes from
  `shared/exit_codes.py`. The README is restructured tool-first with dedicated
  AI Backends and Documentation sections.

### Changed

- **cve-agent**: Inspection saturation is now a soft nudge, not a hard strike —
  after 16 consecutive novel-but-fruitless inspections with no mutation, build,
  conflict reduction, or terminal state, further inspections are classified
  `inspection_saturated` and stop counting as progress; a grace budget is
  granted before saturation is charged against the no-progress strike counter,
  and superseded read-only tool results are digested out of message history to
  stay within context budgets.
- **cve-agent**: Allow dropping changelog conflicts during a backport — a
  conflict in `CHANGES.rst`/`CHANGELOG`/`NEWS`/`HISTORY` may keep the stable
  side (`git checkout --ours` / `git restore --staged`) and record the omission,
  consistent with `semantic_validation.py`'s existing docs classification,
  instead of burning tool-call turns resolving adjacent-entry line churn.
- **cve-agent**: The host-owned state block now tells the model how many
  non-progressing turns remain before automatic termination (`2 of 3`) at both
  the first strike and the inspection-saturated override, instead of a bare
  counter with no stated threshold.
- **cve-agent**: Live log now marks model turn boundaries (`--- turn N ---`,
  with the running non-progress streak) and shows tool target paths and
  non-progress reasons (`no_new_evidence`/`inspection_saturated`), so a
  `progress_warning` is visibly linked to the call and file that triggered it.
- **cve-agent**: The line-editing patch tools use a single `new_text` field name
  across `apply_patch_hunks`, `replace_lines`, and `replace_in_file`, fixing
  repeated schema-validation failures when a model reused one tool's field name
  on another.
- **build**: `[tool.ruff] target-version` aligned to `py310` to match
  `requires-python`, activating `UP045`/`UP035` (`Optional[X]` → `X | None`,
  dropped deprecated `typing` imports) and `B905` (explicit `zip(..., strict=)`).
- **tests**: `reset_oe_tree` pins to a fixed scarthgap commit
  (`OE_SCARTHGAP_REF`, overridable) so repeated integration runs land on a
  stable tree instead of the moving branch tip.
- **tests/benchmark**: Roster metadata audited against OE-Core ground truth at a
  fixed scarthgap ref — each CVE now names exactly the upstream commit(s)
  OE-Core backported, resolved through the recipe's `SRC_URI`
  require/include chains.
- Routine dependency bumps: `step-security/harden-runner` and other GitHub
  Actions in the `actions-deps` group.

### Fixed

- **cve-agent**: Prior attempts' commits are preserved during a no-progress
  retry — `revert_unauthorized_changes` and `refresh_repository_handoff` now
  recognize files a previous attempt already committed (`previously_committed`),
  so cleanup no longer squashes an earlier attempt's fix out of a series and
  crashes with `HANDOFF_RETRY_SCOPE_DRIFT`.
- **cve-agent**: Host-driven cherry-pick sequences are accounted for — a
  `git cherry-pick --continue` that applies the remaining commits of a
  conflicted series is now trusted (`sequence_paths`), so the session can finish
  or roll back instead of holding a correct, building fix it cannot land.
- **cve-agent**: `finish(done)` and the retry handoff refresh now consult the
  same `sequence_paths` that `_validate_trusted_sequence` accepts, fixing a
  second-order gap where durable test-file changes from a trusted cherry-pick
  sequence were still rejected as "outside allowed_files."
- **cve-agent**: Reference scope is anchored across upstream directory renames —
  when a fix commit's path was renamed after the recipe's release, the
  byte-identical pre-image blob at the older path is authorized, fixing
  `HANDOFF_UNKNOWN_OUT_OF_SCOPE` before any model call (e.g. CVE-2026-24049 /
  python3-wheel).
- **cve-agent**: The saturation grace budget resets when real progress lands,
  so exhausting grace on one file early in a session no longer denies grace to
  an unrelated saturation streak later in the same session.
- **cve-agent**: Provider connect/read timeouts are retried like connection
  errors (a Chat Completions request is stateless), bounded by the remaining
  session deadline, so a single stalled call no longer tears down and replays a
  whole AI session; a run-timeout floor is enforced alongside.
- **cve-corrector**: Replayable recipe `SRC_URI` patches are kept on the CVE
  branch even when they fail to cherry-pick cleanly, so a fix that depends on a
  recipe patch's rewrite is no longer resolved against content the devtool
  branch lacks and rejected with `TRANSFER_CONTEXT_MISMATCH` (e.g.
  CVE-2025-47273 / python3-setuptools).
- **tests/benchmark**: Fixed a `ValueError` crash in `plot_cost_by_model` from a
  mismatched `zip(..., strict=True)` over three axes and two panels, and fixed
  the roster test.

## [1.1.0] - 2026-09-07

### Added

- **cve-agent**: Native OpenAI-compatible backend (`--backend openai`) that
  calls a non-streaming `/chat/completions` endpoint directly, running the
  agent loop and closed typed tools inside this project. Supports local
  Ollama without an API key when the model reliably supports function tools.
  Configure via `CVE_AGENT_OPENAI_MODEL` and `CVE_AGENT_OPENAI_BASE_URL`.
- **cve-agent**: Named OpenAI profile system (`--backend openai-<profile>`)
  with strict INI schema under `etc/openai-<profile>.cfg`. Profiles may
  select portable Chat Completions sampling fields, opt into bounded Ollama
  alias preparation, declare versioned `[capabilities]` dialects, define a
  source-free `[probe]` for conformance checks, and name a `[fallback]`
  profile for model/provider-addressable failures.
- **cve-agent**: Provider conformance probe — validates that a backend
  actually supports the required tool-calling dialect before a real run.
- **cve-agent**: Provider capability evidence, dialects, and fallback
  authority — typed policy enforcement that derives progress from trusted
  state and preserves provider failures across retries.
- **cve-agent**: Semantic security validation gate — an offline,
  host-owned equivalence check that a completed build produced a patch
  semantically matching the upstream fix before accepting it for release.
  A successful workflow is reported as `WORKFLOW_COMPLETED_UNVERIFIED` until
  this phase accepts it.
- **cve-agent**: Bounded repository preflight with a typed per-attempt
  durable artifact directory, created before any AI session starts so
  every attempt has a redacted audit trail regardless of outcome.
- **cve-agent**: Corrector repository handoff validation — verifies the
  trusted repository state contract produced by `cve-corrector` before
  handing off to an AI session.
- **cve-agent**: Separate versioned result schema for workflow outcomes
  (`result.json`) and security validation outcomes, decoupling build
  evidence from security acceptance. See `docs/result-schema.md`.
- **cve-agent**: Tracked trusted Git transitions for state-based progress
  accounting — progress is derived from trusted repository state rather
  than model prose or call IDs.
- **cve-agent**: Bounded large-file patch hunk handling to stay within
  model context budgets on large upstream diffs.
- **cve-agent**: `--verify-backend` no-op health check — runs a trivial
  round trip against the selected backend (no file/git operations, no CVE
  workflow) and exits 0 on success. Replaces `--cve-id`/`--cve-list` for
  the invocation.
- **cve-agent**: `--no-knowledge` flag to disable the knowledge base for a
  run (no similar-pattern lookups, no pattern saved on success). Useful for
  benchmarking a model's unaided backporting performance.
- **cve-agent**: Git identity seeding — seeds `GIT_AUTHOR_NAME`,
  `GIT_AUTHOR_EMAIL`, `GIT_COMMITTER_NAME`, and `GIT_COMMITTER_EMAIL` at
  startup from `git config --global user.name`/`user.email` if none of the
  four are already set in the environment. Explicit environment values
  always win.
- **cve-agent**: `revert_to_baseline` escape hatch in the OpenAI backend
  for the model to abandon a failed attempt and return to a clean state.
- **cve-agent**: Live streaming of OpenAI backend tool operations and model
  commentary text to the console via `openai_console.py`.
- **cve-agent**: Typed git tools for the native agent loop (`git show
  HEAD:<path>` in the command allow-list, `git restore --staged`,
  `git checkout --ours/--theirs`, cherry-pick recovery, expanded read-only
  git allowlist).
- **cve-agent**: Typed commit and amend tools for the native agent loop.
- **cve-agent**: Bounded filesystem tools for the native agent loop with
  scoped file-write enforcement.
- **cve-agent**: Controlled build and finish tools for the native agent loop.
- **cve-agent**: Commit-note length budget — a length checker for
  `Conflicts Resolved:` backport notes, a commit-msg hook that rejects
  over-length notes, and a gate that enforces the budget before approving
  a resolution. AI instructions are aligned with the enforced budget.
- **cve-agent**: Allow restoring a file from the original-version base to
  give the model a clean starting point when a hunk is unsalvageable.
- **cve-agent**: Reproducible evaluation harness (`docs/evaluation-harness.md`)
  that enforces fresh identical snapshots, immutable same-campaign resume,
  complete crossover cohorts, baseline-health exclusions, decomposed
  telemetry, and semantic—not legacy union—success metrics.
- **cve-agent**: Isolated LLM backport capability suite
  (`docs/llm-backport-capability-suite.md`) to score a model's patch-
  adaptation ability with host-owned builds, reproducers, semantic
  validation, strict scope checks, and repeated-trial qualification —
  without requiring a full Yocto environment.
- **cve-agent**: Adversarial release gate (`docs/adversarial-release-gate.md`)
  that maps report-derived false positives and hostile model/provider/
  repository cases to offline deterministic tests.
- **cve-corrector**: Cross-layout patch transfer verification with content
  anchors, rollback, and exact path verification. Dirty paths are now
  reported on precheck failure instead of a generic error.
- **cve-corrector**: Merge-commit cherry-pick support — fixes given as
  merge commit SHAs (e.g. GitHub "Merge pull request …") are now
  cherry-picked with `-m 1`. Previously `find_least_conflict_commit()`
  scored them as "0 conflicts" (the best candidate) because the pick never
  started, and the workflow reported `EXIT_CONFLICT` over a pristine tree.
- **cve-corrector**: Relative submodule URL resolution — `.gitmodules`
  URLs like `url = ../../GNOME/gvdb.git` are now resolved against the
  project's real upstream URL instead of the local mirror/workspace path.
  When `--mirror-dir` holds a mirror of the submodule, that local mirror is
  used with `protocol.file.allow=always`.
- **cve-corrector**: Fetch canonical fixes from stale mirrors — when a
  commit is present in a remote mirror that has drifted behind upstream,
  the corrector now fetches it from the canonical source.
- **cve-metadata-extractor**: Ubuntu CVE Tracker source — CVE data now
  comes from a local shallow clone of the Ubuntu CVE Tracker
  (`git.launchpad.net/ubuntu-cve-tracker`), controlled by `--uct-dir`
  (default under the shared data directory). The previous Ubuntu Security
  API source (one HTTP request per CVE) is deprecated and disabled by
  default; re-enable with `--ubuntu-api`. `--no-ubuntu` is now a no-op
  (warns and does nothing).
- **tests/benchmark**: New cve-agent model benchmark suite — runs cve-agent
  across a committed CVE roster of varying difficulty and a selection of
  models, then an AI judge pass on diffs that differ from the human
  reference backport. See `tests/benchmark/README.md`.
- **tests/benchmark**: Tiered rosters (`default`, `balanced`, `extended`,
  `clean-apply`), a chart tool, model-set updates, native OpenAI benchmark
  runner, judge partial fileset overlap scoring, and per-case selection
  helpers (`--list-cases`/`--run-case`).
- **ci**: Python 3.14 added to the test matrix; Python 3.15-dev added as a
  non-blocking experimental job.
- **docs**: Native OpenAI-compatible backend guide
  (`docs/openai-compatible-backend.md`), result schema
  (`docs/result-schema.md`), agent artifacts (`docs/agent-artifacts.md`),
  agent preflight (`docs/agent-preflight.md`), corrector-to-agent handoff
  (`docs/corrector-agent-handoff.md`), safe patch transfer
  (`docs/safe-patch-transfer.md`), semantic security validation
  (`docs/semantic-security-validation.md`), agent progress and budgets
  (`docs/agent-progress-and-budgets.md`), adversarial release gate, and
  isolated backport capability suite.

### Changed

- **cve-agent**: `--verify-backend` replaces `--cve-id`/`--cve-list` for
  the invocation — omit both when using it.
- **cve-agent**: Reviewer feedback is quoted in the AI context to prevent
  model confusion between instructions and feedback.
- **cve-agent**: Stale `conclusion.json` is cleared between resolution
  attempts to prevent a prior run's outcome from poisoning the next retry.
- **cve-agent**: Audited state is preserved across model retries so a
  partially validated fix is not lost when the model retries.
- **cve-agent**: `git show HEAD:<path>` documented and allowed in the
  command allow-list.
- **cve-corrector**: Submodules are reset before checking the devtool tree
  is clean, and submodule directories not registered with devtool are
  force-cleaned, preventing spurious dirty-tree rejections.
- **cve-corrector**: Never applies one commit of a dependent chain alone —
  the whole chain applies or the run stops at a conflict.
- **cve-corrector**: Complete series handoffs are preserved across retries
  so `--continue` applies the remaining commits in the original order.
- **cve-corrector**: Substantive commits are tried before changelog-only
  commits in least-conflict candidate selection.
- **cve-corrector**: Commits already present in the target history are
  never cherry-picked again, preventing accidental double-application.
- **cve-corrector**: A Makefile-only commit is treated as a version-bump
  (not a substantive fix) and deprioritised in candidate selection.
- **cve-corrector**: The real `git am` failure message is reported instead
  of the last retry error.
- **cve-agent**: Allowed-file scope is resolved for files that upstream has
  moved since the backport base, so the session guard does not reject edits
  to legitimately in-scope files.
- **benchmark**: Declined release gates are no longer scored as failed runs;
  the run outcome is read from `result.json` rather than the exit code alone.
- **benchmark**: Durable artifacts are backfilled for patch comparison when
  a prior run left results but no diff.
- **shared**: Git checkout/reset in `copy_missing_files_from_devtool` is
  batched to reduce subprocess overhead.

### Fixed

- **cve-corrector**: Submodules whose `.gitmodules` URL is relative (e.g.
  `url = ../../GNOME/gvdb.git`) no longer fail to initialise — the URL is
  resolved against the real upstream before submodule init.
- **cve-corrector**: Merge-commit fix SHAs no longer falsely score as
  "0 conflicts" in `find_least_conflict_commit()`. Candidates whose pick
  never started are discarded, and `_handle_no_clean_apply()` verifies real
  conflict state before reporting `EXIT_CONFLICT`.
- **cve-agent**: Session file scope is now merge-commit aware.
  `git show` on a merge prints no diff, so a merge fix SHA previously
  produced an empty allowed-files list and the guard rejected every write.
  Scope is computed once in `compute_allowed_files()` and shared between
  `context.md` and the guard.
- **cve-agent**: When file scope cannot be determined, the CVE is escalated
  to human review before an AI session is launched, instead of spending on
  a session that has nothing it is permitted to change.
- **cve-agent**: Upstream commit authorship is restored when the AI
  fabricates a new commit instead of amending the cherry-picked one —
  prevents fabricated author identity from appearing in backport commits.
- **cve-corrector**: Source authorship is preserved in patch transfer so
  the original commit author is not replaced by the tool's git identity.
- **cve-corrector**: Dirty-path details are reported on transfer precheck
  failure instead of a generic "workspace not clean" message.
- **benchmark**: `run_benchmark.sh` run loop hardened; agent environment
  failures are detected and reported separately from CVE resolution failures.
- **tests/integration**: `Index:`-style patches are now recognised in file
  diffing; fixture initial branch is no longer assumed to be `master`.
- **cve-agent**: Honest outcome is recorded for clean-apply cases that are
  already finalised, preventing a successful corrector run from being
  double-counted as an agent resolution.

## [1.0.5] - 2026-08-13

### Added

- **cve-corrector**: `--sign-off` flag (default off) to opt in to a
  local `Signed-off-by` trailer on generated patches/commits. Previously
  `get_git_user_info()` was called unconditionally, stamping every patch
  with whatever git identity resolved in the invoking shell regardless of
  review — a fabricated DCO certification, especially in unattended
  (`--yes`/`--skip-ptest`/`--skip-build`) runs. A signoff already present
  in the upstream commit being backported is preserved either way.
- **cve-agent**: `--sign-off`, forwarded to the `cve-corrector` subprocess
  across the normal, `--continue`, and `--mark-not-applicable` paths.
  Rejected in combination with `--trust`, since auto-approving AI changes
  and certifying a DCO nobody reviewed is the same problem this flag fixes.
- **cve-corrector**: `--premirror` option to fetch upstream history from a
  bitbake-style git mirror (host/path joined by dots, `.git` suffix
  stripped) before falling back to the original upstream URL.
- **cve-corrector**: Preserve the test-modified `local.conf` as
  `local.conf.ptest-debug` when ptest/testimage fails, instead of
  silently restoring the original and discarding the debug state.
- **cve-corrector**: Print build-failure instructions (workspace path,
  `devtool build` command, git amend workflow, `--continue` hint) when a
  build or ptest step fails.
- **cve-corrector**: Detect and remove upstream git-only files that act as
  `configure.ac` sentinels enabling extra test dependencies absent from
  the release tarball (e.g. gnutls's `full_test_suite`), avoiding spurious
  build failures from a git-vs-tarball dependency mismatch.
- **cve-corrector**: Honour the `cpe:` scope in `CVE_STATUS` values, so a
  distro-wide scoped entry (e.g. oe-core's `cve-extra-exclusions.inc`) no
  longer silently marks a CVE Ignored/Patched for every recipe in the
  build — only for recipes whose `CVE_PRODUCT` matches the scope.
- **cve-agent**: Escalate an accepted scope extension (a companion commit
  outside the session's allowed files, e.g. a testsuite update) by
  appending it to the `--fix-url` chain and re-running, auto-accepted
  under `--trust` or prompted when interactive.
- **cve-agent**: Report per-session kiro-cli credit cost, parsed from the
  `Credits: X • Time: Y` summary line, aggregated per CVE and surfaced in
  the single-CVE summary, batch per-CVE lines, batch grand total, agent
  log, and saved results file. Only the kiro backend populates this.

### Changed

- **cve-agent**: Split the monolithic `AGENT_INSTRUCTIONS.md` into a
  phase-independent core plus per-phase fragments (conflict/build/ptest)
  under `cve_agent/instructions/`, embedding only the fragment matching
  the corrector's exit code into the AI context instead of the whole
  manual.
- **cve-agent**: Check out the CVE branch (not the throwaway devtool
  branch) before starting an AI session, and restore devtool-tracked
  tarball files, so AI fixes land where the workflow expects instead of
  being silently discarded on the next resume.
- **cve-agent**: Skip the human-approval prompt for a build/ptest AI
  session that made no changes (unchanged `HEAD`), instead of asking for
  approval twice on the same fix.
- **cve-agent**: Allow scoped `git status --porcelain -- <path>` and a
  single-recipe `bitbake -c cleansstate <recipe>` (no chaining), so the
  agent can recover stale sstate-restored build state without widening
  the command surface for `-c clean` or arbitrary bitbake targets.
- **cve-corrector**: Reset the devtool branch to its patched base before
  re-transferring CVE commits on a build/ptest resume, so an AI-amended
  fix is re-applied cleanly instead of being treated as already applied.
- **cve-corrector**: Pair workspace `git clean -fdx` with
  `bitbake -c cleansstate` before a build, so a stale `do_configure`
  sstate restore no longer leaves regenerated run-time artifacts missing.
- **bump-version.yml**: Bump the minor version component instead of the
  patch component for post-release changes, since they now include
  features as well as fixes.
- Routine dependency bump: `step-security/harden-runner` and
  `github/codeql-action/*` GitHub Actions.

### Fixed

- **cve-corrector**: Fix `create_layer_commit` staging a new CVE patch
  without its recipe `.bb` file when the recipe's directory isn't named
  after the recipe (e.g. acl under `recipes-support/attr/`), and when the
  `.bb`/`.inc` file had no prior `file://` entry to match against.
- **cve-corrector**: Don't rename a pre-existing wildcard bbappend
  (`{recipe}_%.bbappend`) into a version-pinned one when devtool merges a
  new patch into it in place; only rename bbappends devtool just created.
- **cve-corrector**: Fix `_append_src_uri_entries` selecting a trailing
  scoped `SRC_URI:append:class-*` override as the merge target instead of
  the recipe's real `SRC_URI` block, which produced invalid bitbake syntax
  and broke parsing for the whole build.
- **recipe_ops**: Skip CVE patches already listed in `SRC_URI`, fixing a
  duplicate entry when `restore_bbappend_extras` had already merged the
  same patch earlier in the same run.
- **cve-corrector**: Insert CVE patches into the unscoped `SRC_URI:append`
  form (falling back to a sibling `.inc` file, then a new
  `SRC_URI:append` line) instead of a scoped
  `SRC_URI:append:class-nativesdk` override, which previously scoped the
  patch to a single class in recipes like binutils.
- **cve-corrector**: Map version-based not-applicable reasons to
  `fixed-version` instead of `not-applicable-config`, and filter
  non-release git tags (branchpoint, rc, alpha, beta, dev, snapshot,
  nightly, start, base, root, fork, merge) from blame analysis.
- **cve-corrector**: Match mixed-separator version tags (e.g.
  `binutils-2_46.1` against version `2.46.1`) in `find_exact_tag`.
- **url-parser**: Fix gitweb URL deduction for sourceware links that omit
  the `;a=` action parameter, which previously fell through to a
  path-based handler and extracted `gitweb.cgi` instead of the real repo.
- **cve-corrector**: Fail soft (return `None`) instead of crashing with an
  uncaught `FileNotFoundError` when `_git_commit_subject()` runs after
  the devtool workspace has already been removed by `--bbappend` mode's
  reset step.
- **shared**: Keep TLS trust store environment variables
  (`GIT_SSL_CAINFO` and equivalents) in the git env allowlist, fixing
  upstream fetch failures when git comes from a relocatable SDK such as
  Yocto buildtools-extended.
- **cve-corrector**: Log git's stderr when an upstream fetch fails with no
  alternate protocol to retry, instead of losing the actual cause and
  surfacing only a generic "bad object" / conflict error much later.
- **cve-corrector**: Fix ptest log glob and STOP-marker detection to match
  the real timestamped `ptest_log.*` / `ptest-runner.log` layout, and
  handle a truncated pre-patch ptest with zero results as an unusable
  baseline instead of blocking the workflow.
- **cve-agent**: Fix `_find_state_file` reading the corrector state one
  directory too high, which silently dropped ptest before/after results
  from the AI context.

## [1.0.4] - 2026-08-03

### Added

- **cve-corrector** / **cve-agent**: `--fix-url` is now repeatable; two or
  more URLs are merged into one ordered, dependent commit chain that must
  apply in full (no falling back to a single commit or the least-conflicting
  one). Use this for CVEs fixed by a short series of follow-up commits, e.g.
  acl's CVE-2026-XXXXX.
- **cve-agent**: Allow the git commands the documented backport workflow needs:
  `git restore --staged <path>` (index-only unstage), `git checkout
  --ours/--theirs <path>`, `git rm [--cached] <path>`, `git commit -m/-F` and
  `git commit --amend --no-edit/-m/-F`, `git cherry-pick --skip`, plus the
  read-only diagnostics `git ls-files` and `git submodule status`.
- **cve-metadata-extractor**: Checkpoint completed results periodically and
  on interruption (Ctrl-C, exceptions), writing atomically so a failed or
  interrupted save can't truncate prior output. Controlled by
  `--checkpoint-interval` (default 60s; 0 disables periodic saves).

### Changed

- **cve-agent**: Narrow the `fs_write` deny rule `**/tests/**` to this
  project's own test directories, so a recipe's regression tests (e.g. jq's
  `tests/jq.test`) can be edited when they are in the session's Allowed Files
  list. `git reset`, `git stash`, `git submodule update`, `git checkout
  <path>`, and any `--no-verify`/`--force`/`--hard` form remain rejected.
- **cve-agent**: Disable the session timeout in `-i`/`--interactive` mode,
  since a human decides when an interactive session ends. Non-interactive
  (CI) runs still enforce `--session-timeout`.

### Fixed

- **cve-corrector**: Fix Savannah URL deduction to use the `https.git.` host
  and cover `nongnu.org`, so cgit links like
  `cgit.git.savannah.nongnu.org` resolve to a fetchable repo URL instead of
  a redirect-only host.
- **cve-corrector**: Don't clobber `HEAD` symlinks when copying files missing
  from the devtool branch — release tarballs dereference symlinks into real
  directories, and copying those out of devtool previously overwrote the
  symlink with a real directory and stalled every subsequent cherry-pick.
- **cve-corrector**: Initialize git submodules before cherry-picking when a
  recipe is built from a tarball but the upstream repo has submodules (e.g.
  jq's `oniguruma`), preventing a dirty working tree from blocking
  cherry-pick.
- **cve-corrector**: Fix ptest result parsing to match the real
  `PASS:`/`FAIL:`/`SKIP:` (single-colon) log format instead of a
  `PASSED:`/`FAILED:`/`SKIPPED:` format that never matched, which made every
  run report "no regression" regardless of actual results. Also detect tests
  aborted by a per-test timeout and flag incomplete/unreliable runs.
- **cve-agent**: Fix the mandatory build-verification command being rejected
  by the kiro-cli command guard (file redirection is refused unconditionally,
  and compound commands are matched part-by-part); switch to a `tee`-based
  form and read the exit code from `PIPESTATUS[0]`.
- **cve-agent**: Escalate `git checkout` to a forced checkout/reset/clean
  sequence when the devtool workspace is dirty (e.g. regenerated autotools
  files, modified submodule content), instead of silently failing to revert
  unauthorized changes.
- **shared**: Use replace-on-decode (`errors='replace'`) instead of strict
  UTF-8 for external subprocess/file text (git diffs, commit messages, ptest
  logs), so a single non-UTF-8 byte no longer aborts the whole run.
- **shared**: Restrict commit-hash extraction to URLs that structurally
  denote a commit object, eliminating false positives from advisory UUIDs,
  vendor doc IDs, Gerrit change IDs, and repository names that happened to
  look like a hex hash.
- **shared**: Downgrade `git blame` "no such path" warnings to debug level
  for files newly added by the fix commit itself, rather than logging them
  as blame failures.
- **readme**: Replace dead Kiro-cli links.

## [1.0.3] - 2026-07-27

### Added

- **cve-corrector**: Skip CVE if `CVE_STATUS` marks it Ignored or Patched.
- **cve-corrector**: Fail fast when CVE patch is already present in `SRC_URI`.
- **cve-corrector**: `--skip-source` flag to ignore fix commits by source.
- **cve-corrector**: Tag exported patches with release corename.
- **cve-agent**: `-i` short flag for `--interactive`.
- **cve-agent**: Harden and generalize non-interactive backend invocation.
- **cve-agent**: Optional interdiff review of upstream vs backport adaptation.
- **cve-agent**: Record interdiff reproduction artifacts in review diff.
- **cve-agent**: Escalate applicable-but-unsafe backports to human review.

### Changed

- **cve-agent**: Set `claude-sonnet-5` as the default model for the Claude backend.
- **security**: Adopt Ericsson OSPO `SECURITY.md` template with explicit scope.
- **ci**: Pin `publish.yml` build deps by hash for OpenSSF Scorecard compliance.

### Fixed

- **cve-corrector**: Derive devtool commit list from `git cherry`, not a count.
- **cve-corrector**: Skip meta-layer deduction when CVE is already applied.
- **cve-corrector**: Omit CVE tag on prerequisite patches.
- **cve-agent**: Silence expected "workspace not found" message.
- **cve-agent**: Dedupe repeated backport-note blocks and standardize format.
- **shared**: Handle non-UTF-8 recipe files during meta-layer scans.

## [1.0.2] - 2026-07-20

### Added

- **cve-agent**: `claude` backend that drives the Claude Code CLI directly, selectable with `--backend claude` (kiro remains the default). Model names are mapped to Claude aliases, and the backend passes through Anthropic/cloud auth environment variables.
- **tests**: integration test runner accepts `AGENT_BACKEND` / `AGENT_MODEL` environment variables so the agent test cases can run against any registered backend (e.g. `AGENT_BACKEND=claude`), plus opt-in live smoke tests (`CLAUDE_LIVE_TESTS=1 pytest -m live`) that verify the emitted CLI flags and a real conflict resolution against an installed `claude` binary.
- **tests**: CLI contract tests using a stub `claude` executable (argv/env/cwd recording, no API key needed) and guard-parity tests that fail if the Claude backend's tool allow/deny lists drift from the kiro agent manifest.
- **docs**: CI, OpenSSF Best Practices, OpenSSF Scorecard, PyPI, Downloads, Ruff, and mypy status badges added to the README.

### Changed

- **security**: `SECURITY.md` now directs reporters to GitHub's "Report a vulnerability" button instead of email.

### Fixed

- **cve-agent**: don't credit a killed Claude session as resolved.
- **cve-agent**: register the Claude backend lazily to break a circular import.

## [1.0.1] - 2026-07-03

### Fixed

- **cve-corrector**: Run meta-layer branch check at workflow start, failing fast on detached HEAD
- **cve-corrector**: Retry git fetch with alternate transport protocol (https↔git) when initial fetch fails
- **cve-corrector**: Always compare patch-deduced upstream URL against recipe SRC_URI to detect supply-chain mismatches

### Added

- **cve-corrector**: Fetch fix-commit repository as a secondary remote when fix commits live in a different repo than the recipe SRC_URI
- **cve-corrector**: Enrich commit messages with fix provenance references and source attribution
- **cve-metadata-extractor**: Deduce sourceware repository URLs from cgit-style commit links
- **ci**: Add GitHub attestations to the release workflow

## [1.0.0] - 2026-05-25

Initial release of standalone CVE management tools for Yocto/OpenEmbedded.

### Added

- **cve-metadata-extractor**: Find fix commits from multiple public sources (Debian, OSV, CVEList V5, Ubuntu)
- **cve-corrector**: Automate CVE backporting to Yocto recipes via devtool
- **cve-agent**: AI-assisted conflict resolution for CVE backports
- Plugin system for custom CVE sources and AI backends (`extra/` directory)
- XDG Base Directory compliant data/cache storage
- Minimal dependencies: only `requests` and `packaging`
- Python 3.10+ supported
- GitHub Actions CI (lint, type check, tests across Python 3.10–3.13)
- Automated publishing to PyPI via Trusted Publishing (OIDC)
- Pre-commit hooks (ruff, mypy)

[Unreleased]: https://github.com/Ericsson/yocto-security-tools/compare/v1.4...HEAD
[1.4]: https://github.com/Ericsson/yocto-security-tools/compare/v1.3...v1.4
[1.3]: https://github.com/Ericsson/yocto-security-tools/compare/v1.2...v1.3
[1.2]: https://github.com/Ericsson/yocto-security-tools/compare/v1.1...v1.2
[1.1.0]: https://github.com/Ericsson/yocto-security-tools/compare/v1.0.5...v1.1
[1.0.5]: https://github.com/Ericsson/yocto-security-tools/compare/v1.0.4...v1.0.5
[1.0.4]: https://github.com/Ericsson/yocto-security-tools/compare/v1.0.3...v1.0.4
[1.0.3]: https://github.com/Ericsson/yocto-security-tools/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/Ericsson/yocto-security-tools/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/Ericsson/yocto-security-tools/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/Ericsson/yocto-security-tools/releases/tag/v1.0.0

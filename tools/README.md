<!-- SPDX-License-Identifier: MIT -->
# tools/

Standalone, dev-only scripts for ad-hoc analysis. Nothing here is part of the
installed `yocto-security-tools` package or its runtime dependencies — see
`AGENTS.md` ("Minimize Dependencies") for why `requests`/`packaging` are the
only runtime deps.

## plot_source_distribution.py

Analyzes the source distribution and complementarity of a `cve-metadata.json`
file produced by `cve-metadata-extractor` (optionally enriched with
additional closed sources not part of the extractor's own registry).
Generates 7 PNG charts:

| File | Shows |
|------|-------|
| `coverage_by_source.png` | How many CVEs each source contributed data for, split into CVEs with an actual fix-commit hash vs. CVEs with only patch/reference data |
| `coverage_by_source_upstream_only.png` | Same as above, but restricted to public upstream sources only. Any source name not registered by `cve_metadata_extractor`'s own `SOURCE_REGISTRY` is excluded from the underlying data *before* plotting, not just hidden — the generated PNG contains no trace of it |
| `upstream_vs_combined_gain.png` | How much closed enrichment sources improve coverage *on top of* upstream alone — CVEs with any data, CVEs with a fix-commit hash, and distinct fix-commit hashes, each compared upstream-only vs. upstream+closed. Sets are unioned across sources so overlapping contributions aren't double-counted, giving a real "how much do we gain" answer rather than a sum of individual sources' unique contributions |
| `volume_by_source.png` | Raw hash/patch entry volume contributed per source |
| `overlap_cve_level.png` | Pairwise Jaccard overlap — did both sources say *something* about the same CVE |
| `overlap_hash_level.png` | Pairwise Jaccard overlap — did both sources point to the *identical* fix commit |
| `unique_contribution.png` | Fix-commit hashes found by only one source, exactly one other source (with that source named), or 3+ sources — shows what's lost if a source is dropped, and which other source it most overlaps with |

Any source name found in the input file that is neither registered by
`cve_metadata_extractor`'s own `SOURCE_REGISTRY` nor derived from OpenEmbedded
patches (`oe_patch`, `oe_patch_header`; see `PUBLIC_SOURCES` in the script) is
treated as closed enrichment data and visually
distinguished (orange color) from public sources in every chart,
with a caption note. The script never hardcodes the name of any specific
closed source — whatever source names actually appear in the input
`cve-metadata.json` are read and labeled as-is (unless `--internal` is passed,
see below); the internal/public distinction is derived entirely from
`cve_metadata_extractor`'s actual registered sources, not from a fixed list of
vendor names.

`UPSTREAM_SOURCES` in the script lists the source names
`cve_metadata_extractor`'s actual `SOURCE_REGISTRY` registers today
(debian.py, osv.py, uct.py, cvelistv5.py, the last of which also registers
`nvd`), plus the legacy `ubuntu` name kept so `cve-metadata.json` files
produced before the switch to UCT's local clone still classify as public, and
`OE_SOURCES` covers the sources written by
`tests/integration/enrich_metadata_from_oe.py`. The OE-derived sources come
from public data, so they are never treated as internal.

`nvd` is merged into `cvelistv5` before any metric is computed: NVD mirrors
CVEListV5 data, and the two show 100% CVE-level and hash-level overlap in
practice. Keeping them as separate rows/bars would double-count the same
underlying data and hide that the combined pair still contributes a small
amount (~6% of its hashes in a sample run) that no other source reports.
See `MERGED_SOURCES` in the script to add/adjust merges.

### Usage

Requires `matplotlib`, which is intentionally **not** a runtime dependency of
this project. Install it in your virtualenv first:

```bash
pip install matplotlib==3.10.1
python3 tools/plot_source_distribution.py cve-metadata.json --output-dir plots/
```

The script also prints a text summary (CVE coverage, hash/patch counts per
source) to stdout before generating the charts.

Pass `--internal` to anonymize the internal sources: their names become
`internal-1`, `internal-2`, ... (numbered by sorted real name, so stable across
runs on the same data). The rename happens on the data before anything is
printed or plotted, so the real names appear in no chart label, caption or the
stdout summary. Public sources, including `oe_patch` and `oe_patch_header`, keep
their names, and the aliases are still drawn in the internal (orange) color.

```bash
python3 tools/plot_source_distribution.py cve-metadata.json --internal --output-dir plots/
```

## plot_benchmark_results.py

Plots a `cve-agent` model benchmark run — the `agent_results.csv` /
`judge_results.csv` pair written by `tests/benchmark/run_benchmark.sh` (see
`tests/benchmark/README.md` for the CSV schemas). Generates 6 PNG charts:

| File | Shows |
|------|-------|
| `outcome_by_model.png` | Stacked run outcomes per model, with each model's reference-equivalent rate called out |
| `bucket_by_model.png` | The raw `diff_bucket` distribution per model — the textual-distance signal *before* the judge reclassifies a large-but-equivalent diff as a success. Read against `outcome_by_model.png` to see how much of a model's apparent divergence is cosmetic |
| `cost_by_model.png` | Total credits, average credits per run, and credits per *usable* backport (total credits divided by reference-equivalent results) |
| `quality_vs_cost.png` | Average credits per run vs. reference-equivalent rate, one point per model — the price/accuracy tradeoff |
| `effort_by_model.png` | Average wall-clock duration and average tool-call count. A high call count next to a low equivalent rate is thrashing, not thoroughness |
| `outcome_matrix.png` | Per-CVE × per-model outcome grid. A weak *column* is a weak model; a uniformly bad *row* is a CVE (or a reference patch) that defeats every model, which is a property of the roster rather than a model result |

The central metric is the **outcome collapse** in `classify_outcome`: neither
CSV column answers "did the model do the job?" on its own. `diff_bucket`
measures how far the generated patch drifted textually from the human
reference backport, and the judge verdict says whether that drift is
behavioral. So a `major` diff judged `stylistic` counts as **equivalent**,
while a `partial` diff judged `meaningful` does not. Each run collapses to
exactly one of: `equivalent`, `divergent` (judged `meaningful`), `unjudged`,
`no-patch` (exit 0 but the corrector bailed before producing a patch), or
`failed` (non-zero exit or `TIMEOUT`).

A model with zero equivalent backports has an *undefined* credits-per-usable
ratio, not an infinite one; that bar is drawn full-width in the failure color
and labeled, so "cheap but useless" cannot be misread as "cheap".

Charts use the Okabe-Ito palette (distinguishable under the common forms of
color blindness) and every bar and cell is annotated with its value or a
glyph, so no chart depends on hue alone being read correctly.

### Usage

Requires `matplotlib`, which is intentionally **not** a runtime dependency of
this project. Install it in your virtualenv first:

```bash
pip install matplotlib==3.10.1
python3 tools/plot_benchmark_results.py \
    tests/benchmark/test-results/bench_20260828_145923
```

`--judge-csv <judge_results.csv>` (written by `tests/benchmark/judge_campaign.py`)
splits the "needs review" family by the judge's verdict: **patch, judged
equivalent to reference** (identical, stylistic, comment-only or
structural-only), **patch, judged meaningfully different**, and **review item
without a comparable patch** (no patch, no reference, or no files in common).
A review row without a recognised verdict stays in "needs review". The verdict
measures similarity to the human reference only, with no build or test behind it.

PNGs are written into the results directory by default; use `--output-dir` to
send them elsewhere. The script also prints the same figures as a text table
(plus a per-CVE equivalent rate across models) to stdout, so a run can be
quoted into a report without opening the images.

The pure data layer (`classify_outcome`, `aggregate`, `rank_models`,
`build_matrix`) is covered by `tests/tools/test_plot_benchmark_results.py`.
Those tests do not import matplotlib — the plotting functions import it
lazily for exactly that reason — so they run in CI without adding a
dependency.

## plot_corrector_results.py

Plots a bulk `cve-corrector`/`cve-agent` integration test run — the
`results_<mode>.csv` written by `tests/integration/test_cve_corrector.sh`
(see `tests/integration/result_schema.py` for the status/outcome columns).
Generates 3 PNG charts:

| File | Shows |
|------|-------|
| `status_distribution.png` | Every distinct `status` value the test runner can emit, colored by outcome family |
| `family_breakdown.png` | The same data collapsed into a single stacked bar of outcome families |
| `recipe_breakdown.png` | Outcome family per recipe, so a recipe that always needs agent involvement or review stands out from one that resolves identically every time |

The outcome taxonomy (`classify_family`) groups the raw `status` column into
outcome families:

- **direct success** — `IDENTICAL`, `SUCCESS`, `ALREADY_APPLIED`: `cve-corrector`
  alone reached this result, no AI backend was ever invoked.
- **agent-resolved (verified)** — `AGENT_RESOLVED`: `cve-agent` resolved a
  conflict/build/ptest failure and the result passed the semantic
  security-equivalence gate (`SECURITY_VERIFIED`).
- **produced a patch, needs review** — `SECURITY_REVIEW_REQUIRED`,
  `WORKFLOW_COMPLETED_UNVERIFIED`: a patch exists and the workflow/build
  completed, but automatic verification could not confirm it is a correct
  fix. Kept visually distinct from a verified success on purpose — "a patch
  was produced" is not the same claim as "the fix was confirmed correct".
- **skipped** — any `SKIP*` status (pre-existing build/ptest failure, not
  applicable, fetch failed).
- **failed (pre-existing)** — `FAIL_*` statuses raised by the corrector run or
  its environment before the AI could act: `CHECKOUT_ERROR`, `METADATA_ERROR`,
  `GIT_ERROR`, `DEVTOOL_ERROR`, `PTEST_PREEXISTING`, `BUILD_PREEXISTING`,
  `IGNORED_BY_STATUS`, `PREP_BASE_MISMATCH` (`PREEXISTING_FAIL_SUFFIXES`).
  `cve-agent` is only started for the recoverable exit codes, so these are
  never an AI shortfall.
- **failed (tool)** — a `FAIL_*` row whose `failure_code` is a limit of the
  corrector-to-agent handoff or the patch transfer rather than a model outcome:
  `HANDOFF_REFERENCE_DRIFT`, `TRANSFER_NO_TARGET_PATH`,
  `TRANSFER_UNSUPPORTED_FILE_TYPE` (`TOOL_FAILURE_CODES`). The status chart shows
  them as `FAIL_TOOL_<code>`. Drawn only when a run has such a row. The list is
  explicit because other `HANDOFF_*`/`TRANSFER_*` codes can follow from what the
  model did; they stay under failed (AI).
- **failed (AI)** — every other `FAIL*` status (agent outcomes such as
  `WORKFLOW_FAILED`, `SECURITY_REJECTED`, `PROVIDER_TIMEOUT`, the recoverable
  corrector codes after a failed agent retry, `TIMEOUT`), and any future status
  this script does not yet recognize (fails loud as a visible red bar rather
  than silently vanishing from the chart).

Colors come from the Okabe-Ito palette (distinguishable under the common
forms of color blindness) and every bar is annotated with its value, so no
chart depends on hue alone being read correctly.

### Usage

Requires `matplotlib`, which is intentionally **not** a runtime dependency of
this project. Install it in your virtualenv first:

```bash
pip install matplotlib==3.10.1
python3 tools/plot_corrector_results.py \
    tests/integration/test-results/bulk_20261001_153754 --mode full-enriched
```

PNGs are written into the results directory by default; use `--output-dir` to
send them elsewhere. `--mode` is only required if the directory has more than
one `results_*.csv` (e.g. from different test modes); it is auto-detected
otherwise. The script also prints the same figures as a text table to
stdout, so a run can be quoted into a report without opening the images.

The pure data layer (`classify_family`, `status_counts`, `family_counts`,
`recipe_breakdown`, `find_results_csv`, `read_results_csv`) is covered by
`tests/tools/test_plot_corrector_results.py`. Those tests do not import
matplotlib — the plotting functions import it lazily for exactly that
reason — so they run in CI without adding a dependency.

#!/usr/bin/env python3
# Copyright (C) 2026 Ericsson AB
# SPDX-License-Identifier: MIT
"""Shared verdict taxonomy and small helpers for the tools/plot_*.py scripts.

Not a package (tools/ is intentionally not one -- these scripts are dev-only
and not shipped, see AGENTS.md "Minimize Dependencies"). A script that needs
a name from here inserts its own directory into ``sys.path`` first, the same
way ``plot_model_outcome_comparison.py`` already imports from
``plot_corrector_results.py``, so it keeps working both run directly
(``python3 tools/plot_x.py``) and loaded by path from a test.

Only truly duplicated values live here: the judge verdict groups and their
labels/colors (:data:`VERDICTS`, :data:`GROUP_COLORS`) are byte-identical
between ``plot_judge_results.py`` and ``plot_model_judge_comparison.py``, and
:func:`read_judge_csv` is byte-identical between ``plot_judge_agreement.py``
and ``plot_model_judge_comparison.py``. A script needing more than this base
set (e.g. ``plot_model_judge_comparison.py``'s extra verdicts for a failed or
unjudged patch) extends it locally rather than this module growing
script-specific cases.
"""
from __future__ import annotations

import csv
import sys
from pathlib import Path

GROUP_EQUIVALENT = 'equivalent to the reference'
GROUP_DIVERGENT = 'meaningfully different'
GROUP_NOT_COMPARABLE = 'no comparable patch'
GROUP_OTHER = 'other / unrecognised verdict'

# Okabe-Ito palette (distinguishable under the common forms of color
# blindness), shared by every chart that colors a verdict by its group.
GROUP_COLORS = {
    GROUP_EQUIVALENT: '#009E73',
    GROUP_DIVERGENT: '#E69F00',
    GROUP_NOT_COMPARABLE: '#56B4E9',
    GROUP_OTHER: '#999999',
}

# judge_results.csv ``judgment`` -> (group, display label), for every verdict
# tests/benchmark/judge_campaign.py can write.
VERDICTS = {
    'identical': (GROUP_EQUIVALENT, 'identical to the reference'),
    'stylistic': (GROUP_EQUIVALENT, 'stylistic difference only'),
    'comment-only': (GROUP_EQUIVALENT, 'comment-only difference'),
    'structural-only': (GROUP_EQUIVALENT, 'only the touched files differ'),
    'meaningful': (GROUP_DIVERGENT, 'meaningful difference'),
    'no-patch': (GROUP_NOT_COMPARABLE, 'no patch committed'),
    'no-reference': (GROUP_NOT_COMPARABLE, 'no reference patch'),
    'file-mismatch': (GROUP_NOT_COMPARABLE, 'no files in common'),
}

# Verdict -> group only (no label), for a tool that just needs to tell
# whether two verdicts land in the same group.
VERDICT_GROUP = {verdict: group for verdict, (group, _label) in VERDICTS.items()}


def read_judge_csv(path: Path) -> dict[str, str]:
    """Return ``{cve_id: judgment}`` for one ``judge_results.csv``.

    Args:
        path: Path to the judge results CSV.

    Returns:
        The judgment per CVE that has one (a row with an empty judgment,
        which should not occur in a finished run, is skipped).

    Raises:
        SystemExit: If the file is missing or has no ``cve_id``/``judgment``
            column.
    """
    if not path.is_file():
        raise SystemExit(f'error: {path} does not exist')
    with open(path, newline='', encoding='utf-8') as fh:
        reader = csv.DictReader(fh)
        fields = reader.fieldnames or ()
        if 'cve_id' not in fields or 'judgment' not in fields:
            raise SystemExit(f'error: {path} has no cve_id/judgment columns')
        return {row['cve_id']: row['judgment'] for row in reader if row['judgment']}


def caption(fig, text: str) -> None:
    """Attach a small explanatory caption under a figure."""
    fig.text(0.01, 0.01, text, fontsize=7.5, color='#555555', ha='left', va='bottom')


def require_matplotlib() -> None:
    """Exit with an informative message if matplotlib is not importable.

    matplotlib is intentionally not a runtime dependency of
    yocto-security-tools (these are standalone dev tools), so every
    plot_*.py entry point checks for it up front instead of failing with a
    raw ``ModuleNotFoundError`` partway through.

    Raises:
        SystemExit: Exit code 1, if ``import matplotlib`` fails.
    """
    try:
        import matplotlib  # noqa: F401
    except ImportError:
        print('error: matplotlib is required for this script but is not installed.\n'
              'This is a standalone dev tool; matplotlib is intentionally not a runtime\n'
              'dependency of yocto-security-tools. Install it with:\n\n'
              '    pip install matplotlib\n', file=sys.stderr)
        raise SystemExit(1) from None


def parse_name_path_arg(spec: str, spec_format: str = 'model=path') -> tuple[str, Path]:
    """Parse one ``name=path`` CLI argument into ``(name, Path)``.

    Args:
        spec: A raw ``name=path`` string.
        spec_format: The expected format to show in the error message when
            ``spec`` has no ``=`` (e.g. ``'model=path'`` or
            ``'name=results_dir'``).

    Returns:
        The ``(name, path)`` pair.

    Raises:
        SystemExit: If the spec has no ``=`` or no name before it.
    """
    if '=' not in spec:
        raise SystemExit(f"error: '{spec}' is not {spec_format}")
    name, _, raw_path = spec.partition('=')
    if not name:
        raise SystemExit(f"error: '{spec}' has no model name before '='")
    return name, Path(raw_path)

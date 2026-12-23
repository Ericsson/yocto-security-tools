# Copyright (C) 2026 Ericsson AB
# SPDX-License-Identifier: MIT
"""Tests for cve_agent — data classes, config, and helpers."""
from unittest.mock import patch

import pytest

from cve_agent import (
    EXIT_BUILD_ERROR,
    EXIT_CHECKOUT_ERROR,
    EXIT_CONFLICT,
    EXIT_IGNORED_BY_STATUS,
    EXIT_NOT_APPLICABLE,
    EXIT_PATCH_ERROR,
    EXIT_PTEST_ERROR,
    RECOVERABLE_EXITS,
    UNRECOVERABLE_EXITS,
    get_agent_dir,
    resolve_agent_instructions,
)


def test_get_agent_dir(tmp_path):
    ws = tmp_path / "build" / "workspace" / "sources" / "busybox"
    ws.mkdir(parents=True)
    agent_dir = get_agent_dir(ws)
    assert agent_dir == tmp_path / "build" / "workspace" / "cve_agent" / "busybox"
    assert agent_dir.exists()


@pytest.mark.parametrize("code,recoverable", [
    (EXIT_CONFLICT, True),
    (EXIT_PTEST_ERROR, True),
    (EXIT_BUILD_ERROR, True),
    (EXIT_CHECKOUT_ERROR, False),
    (EXIT_PATCH_ERROR, False),
    (EXIT_NOT_APPLICABLE, False),
    (EXIT_IGNORED_BY_STATUS, False),
])
def test_exit_code_classification(code, recoverable):
    assert (code in RECOVERABLE_EXITS) == recoverable
    assert (code in UNRECOVERABLE_EXITS) == (not recoverable)
    assert RECOVERABLE_EXITS.isdisjoint(UNRECOVERABLE_EXITS)


def test_resolve_agent_instructions_prefers_stable_copy(tmp_path):
    stable = tmp_path / "stable" / "AGENT_INSTRUCTIONS.md"
    packaged = tmp_path / "packaged" / "AGENT_INSTRUCTIONS.md"
    stable.parent.mkdir()
    packaged.parent.mkdir()
    stable.write_text("stable")
    packaged.write_text("packaged")

    with patch("cve_agent.setup.STABLE_AGENT_INSTRUCTIONS", stable), \
         patch("cve_agent.setup.PACKAGED_AGENT_INSTRUCTIONS", packaged):
        assert resolve_agent_instructions() == stable


def test_resolve_agent_instructions_falls_back_to_packaged(tmp_path):
    stable = tmp_path / "stable" / "AGENT_INSTRUCTIONS.md"  # never created
    packaged = tmp_path / "packaged" / "AGENT_INSTRUCTIONS.md"
    packaged.parent.mkdir()
    packaged.write_text("packaged")

    with patch("cve_agent.setup.STABLE_AGENT_INSTRUCTIONS", stable), \
         patch("cve_agent.setup.PACKAGED_AGENT_INSTRUCTIONS", packaged):
        assert resolve_agent_instructions() == packaged

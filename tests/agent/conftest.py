# Copyright (C) 2026 Ericsson AB
# SPDX-License-Identifier: MIT
"""Shared fixtures for cve_agent tests."""
import pytest


@pytest.fixture(autouse=True)
def _no_kiro_cli_probe(monkeypatch):
    """Stop KiroBackend from shelling out to the real kiro-cli to probe the
    engine (``settings``/``--help``). Many tests replace ``subprocess``
    wholesale and assert on the exact calls made; the probe would pollute
    them. Tests that exercise the probe override ``_kiro_output`` themselves.
    """
    monkeypatch.setattr("cve_agent.kiro_backend._kiro_output", lambda *args: "")

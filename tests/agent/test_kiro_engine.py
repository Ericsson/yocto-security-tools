# Copyright (C) 2026 Ericsson AB
# SPDX-License-Identifier: MIT
"""Runtime kiro-cli engine (V2/V3) detection and pinning."""
import pytest

from cve_agent import kiro_backend as kb


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.delenv(kb.ENGINE_ENV, raising=False)


def _fake_output(monkeypatch, settings="", help_text=""):
    def fake(*args):
        return settings if args[0] == "settings" else help_text
    monkeypatch.setattr(kb, "_kiro_output", fake)


def test_no_pin_adds_no_engine_flag(monkeypatch):
    _fake_output(monkeypatch, help_text="--agent-engine")
    cmd = kb.KiroBackend._build_kiro_cmd("p", None, "m", interactive=False)
    assert "--agent-engine" not in cmd


@pytest.mark.parametrize("engine", ["v2", "v3", "V3"])
def test_pin_adds_engine_flag(monkeypatch, engine):
    monkeypatch.setenv(kb.ENGINE_ENV, engine)
    _fake_output(monkeypatch, help_text="--agent-engine <ENGINE>")
    cmd = kb.KiroBackend._build_kiro_cmd("p", None, "m", interactive=False)
    i = cmd.index("--agent-engine")
    assert cmd[i + 1] == engine.lower()
    assert cmd[-1] == "p"


def test_pin_ignored_when_cli_lacks_flag(monkeypatch):
    monkeypatch.setenv(kb.ENGINE_ENV, "v2")
    _fake_output(monkeypatch, help_text="--agent <AGENT>")
    cmd = kb.KiroBackend._build_kiro_cmd("p", None, "m", interactive=False)
    assert "--agent-engine" not in cmd


def test_invalid_pin_is_ignored(monkeypatch):
    monkeypatch.setenv(kb.ENGINE_ENV, "v9")
    assert kb.requested_engine() is None


@pytest.mark.parametrize("settings,interactive,expected", [
    ("v3 (global)\n", False, "v3"),
    ("v2 (global)\n", True, "v2"),
    ("", True, "v3"),      # unset: V3 interactively
    ("", False, "v2"),     # unset: V2 headless
    ("junk", False, "v2"),
])
def test_detect_engine_from_settings(monkeypatch, settings, interactive, expected):
    _fake_output(monkeypatch, settings=settings)
    assert kb.detect_engine(interactive) == expected


def test_pin_wins_over_settings(monkeypatch):
    monkeypatch.setenv(kb.ENGINE_ENV, "v2")
    _fake_output(monkeypatch, settings="v3 (global)")
    assert kb.detect_engine(True) == "v2"

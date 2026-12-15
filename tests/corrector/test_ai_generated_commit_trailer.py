# Copyright (C) 2026 Ericsson AB
# SPDX-License-Identifier: MIT
"""The layer commit carries the AI-Generated trailer found in new patches."""
import subprocess
from pathlib import Path
from unittest.mock import patch

from cve_corrector.meta_layer import _new_patch_ai_trailers, create_layer_commit
from shared.patch import ai_generated_trailers

PATCH = """From abc Mon Sep 17 00:00:00 2001
Subject: [PATCH] fix it

Adapted for stable.

AI-Generated: kiro:claude-sonnet-5
CVE: CVE-2026-1
---
 a.c | 1 +
+AI-Generated: not-a-trailer
"""


def _layer(tmp_path: Path) -> Path:
    meta = tmp_path / "meta"
    recipe_dir = meta / "recipes-core" / "foo"
    recipe_dir.mkdir(parents=True)
    (recipe_dir / "foo_1.0.bb").write_text("SRC_URI = 'x'\n")
    (recipe_dir / "CVE-2026-1.patch").write_text(PATCH)
    subprocess.run(["git", "init", "-q"], cwd=meta, check=True)
    return meta


def test_trailers_only_from_header():
    assert ai_generated_trailers(PATCH) == ["AI-Generated: kiro:claude-sonnet-5"]


def test_new_patch_trailers_found(tmp_path):
    assert _new_patch_ai_trailers(_layer(tmp_path), "foo") == [
        "AI-Generated: kiro:claude-sonnet-5"]


def test_layer_commit_message_has_trailer(tmp_path, caplog):
    import logging
    meta = _layer(tmp_path)
    with patch("cve_corrector.meta_layer.run_cmd", return_value=1), \
            caplog.at_level(logging.INFO, logger="cve_corrector"):
        create_layer_commit(meta, "foo", "CVE-2026-1", skip_confirm=True)
    assert "AI-Generated: kiro:claude-sonnet-5\n" in "\n".join(caplog.messages)

# Copyright (C) 2026 Ericsson AB
# SPDX-License-Identifier: MIT
"""Comprehensive tests for cve_agent.context — context building edge cases."""
from pathlib import Path
from unittest.mock import patch

import pytest

from cve_agent import EXIT_BUILD_ERROR, EXIT_CONFLICT, EXIT_PTEST_ERROR
from cve_agent.context import (
    _build_header,
    _read_ptest_results,
)


class TestContextAllowedFilesHeader:
    """Context always includes allowed file list regardless of exit code."""

    @pytest.mark.parametrize("exit_code", [0, EXIT_CONFLICT, EXIT_PTEST_ERROR, EXIT_BUILD_ERROR])
    @patch('cve_agent.context.get_all_upstream_shas', return_value=['abc'])
    @patch('cve_agent.context.get_upstream_sha', return_value='abc')
    @patch('cve_agent.context.run_git_stdout', return_value='file.c')
    def test_has_allowed_files(self, mock_git, mock_sha, mock_all, exit_code):
        result = _build_header('CVE-1', 'r', exit_code, Path('/ws'), {})
        assert 'Allowed Files' in result


class TestContextModelName:
    @patch('cve_agent.context.get_all_upstream_shas', return_value=['abc'])
    @patch('cve_agent.context.get_upstream_sha', return_value='abc')
    @patch('cve_agent.context.run_git_stdout', return_value='')
    def test_model_in_header(self, *_):
        result = _build_header('CVE-1', 'r', 0, Path('/ws'), {},
                               model='claude-sonnet-4-20250514')
        assert 'claude-sonnet-4-20250514' in result

    @patch('cve_agent.context.get_all_upstream_shas', return_value=['abc'])
    @patch('cve_agent.context.get_upstream_sha', return_value='abc')
    @patch('cve_agent.context.run_git_stdout', return_value='file.c')
    def test_native_header_requires_typed_tools_without_shell_syntax(self, *_):
        result = _build_header(
            'CVE-1', 'r', 0, Path('/ws'), {}, model='local', backend='openai',
            backend_profile='qwen-coder-next-l40s')
        assert 'this native session has no shell' in result
        assert 'typed file, Git, build, and terminal tools' in result
        assert '**Backend**: openai' in result
        assert '**Backend profile**: qwen-coder-next-l40s' in result
        assert 'git status' not in result
        assert 'staged with `git add`' not in result


class TestContextPtestResults:
    @patch('cve_agent.context._find_state_file', return_value=None)
    def test_ptest_log_aborted_lines(self, _, tmp_path):
        """A ptest killed by timeout emits no PASS/FAIL line for itself —
        it must still surface in the AI context instead of being silently
        dropped."""
        ws = tmp_path / 'build' / 'workspace' / 'sources' / 'jq'
        ws.mkdir(parents=True)
        log = tmp_path / 'ptest.log'
        log.write_text(
            'PASS: optionaltest\n'
            'ERROR: Exited from signal Killed (9)\n'
            'TIMEOUT: /usr/lib/jq/ptest\n'
        )
        with patch('cve_agent.context._find_ptest_log', return_value=log):
            result = _read_ptest_results(ws)
        assert 'Aborted/killed test cases' in result
        assert 'TIMEOUT: /usr/lib/jq/ptest' in result

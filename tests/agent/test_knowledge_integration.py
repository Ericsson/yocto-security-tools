# Copyright (C) 2026 Ericsson AB
# SPDX-License-Identifier: MIT
"""Tests for cve_agent knowledge base integration — pattern lifecycle."""
import threading
from pathlib import Path
from unittest.mock import patch

from cve_agent import AgentConfig
from cve_agent.context import _gather_knowledge
from cve_agent.knowledge import (
    KnowledgeBase,
    create_pattern,
    save_knowledge_pattern,
)


def _cfg(**kwargs):
    defaults = dict(cve_id='CVE-2025-0001', cve_info_path=Path('/tmp/c.json'))
    defaults.update(kwargs)
    return AgentConfig(**defaults)


class TestSavePattern:
    @patch('builtins.input', return_value='')
    def test_accept_default_saves_full_pattern(self, _, tmp_path):
        kb = KnowledgeBase(tmp_path / 'kb.json')
        cfg = _cfg(trust_mode=False)
        save_knowledge_pattern(cfg, kb, 'summary', 'abc123', 'busybox',
                               details={'affected_files': ['a.c'],
                                        'per_file_changes': {'a.c': 'adapted'},
                                        'diff_stat': '+1 -1',
                                        'commit_message': 'Fix CVE'})
        patterns = kb.list_patterns()
        assert len(patterns) == 1
        p = patterns[0]
        assert p.upstream_sha == 'abc123'
        assert p.affected_files == ['a.c']
        assert p.per_file_changes == {'a.c': 'adapted'}
        assert p.diff_stat == '+1 -1'
        assert p.commit_message == 'Fix CVE'


class TestSimilarPatternInContext:
    @patch('cve_agent.context._get_conflicted_files', return_value=['a.c'])
    def test_pattern_included_in_context(self, _, tmp_path):
        kb = KnowledgeBase(tmp_path / 'kb.json')
        kb.add_pattern(create_pattern(
            'auto', 'busybox', '*', 'adapted API', 'CVE-2025-0001',
            upstream_sha='abc123', affected_files=['a.c']))
        result = _gather_knowledge(kb, 'busybox', Path('/ws'))
        assert 'CVE-2025-0001' in result
        assert 'adapted API' in result


class TestConcurrentAccess:
    def test_concurrent_writes_safe(self, tmp_path):
        path = tmp_path / 'kb.json'
        errors = []
        lock = threading.Lock()

        def writer(thread_id):
            try:
                kb = KnowledgeBase(path=path)
                for i in range(5):
                    with lock:
                        kb.add_pattern(create_pattern(
                            'auto', f'recipe-{thread_id}', '*',
                            f'fix-{i}', f'CVE-{thread_id}-{i}'))
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=writer, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert not errors
        kb = KnowledgeBase(path=path)
        patterns = kb.list_patterns()
        assert len(patterns) == 20  # 4 threads * 5 patterns

from __future__ import annotations

import sqlite3
import pytest
from pathlib import Path

from solsoc.triage.tune import (
    _analyze_patterns,
    _extract_title_pattern,
    _make_suggestion,
    _append_to_ignore,
)


class TestExtractTitlePattern:
    def test_removes_ip(self):
        pattern = _extract_title_pattern("Connection from 203.0.113.45 on port 22")
        assert "203.0.113.45" not in pattern
        assert "<IP>" in pattern

    def test_removes_hash(self):
        pattern = _extract_title_pattern("File hash d41d8cd98f00b204e9800998ecf8427e detected")
        assert "d41d8cd98f00b204" not in pattern
        assert "<HASH>" in pattern

    def test_keeps_words(self):
        pattern = _extract_title_pattern("Antivirus definition update completed")
        assert "Antivirus" in pattern
        assert "update" in pattern


class TestAnalyzePatterns:
    def _make_overrides(self, title: str, llm: str, analyst: str, count: int) -> list[dict]:
        return [
            {"alert_title": title, "llm_verdict": llm, "analyst_verdict": analyst, "source": "wazuh"}
            for _ in range(count)
        ]

    def test_detects_pattern_with_enough_occurrences(self):
        overrides = self._make_overrides("Antivirus update", "TRUE_POSITIVE", "FALSE_POSITIVE", 5)
        patterns = _analyze_patterns(overrides)
        assert len(patterns) == 1
        assert patterns[0]["count"] == 5

    def test_ignores_pattern_below_threshold(self):
        overrides = self._make_overrides("Antivirus update", "TRUE_POSITIVE", "FALSE_POSITIVE", 2)
        patterns = _analyze_patterns(overrides)
        assert len(patterns) == 0

    def test_sorts_by_count_descending(self):
        overrides = (
            self._make_overrides("Alert A", "TRUE_POSITIVE", "FALSE_POSITIVE", 5) +
            self._make_overrides("Alert B", "NEEDS_REVIEW", "FALSE_POSITIVE", 3)
        )
        patterns = _analyze_patterns(overrides)
        assert patterns[0]["count"] >= patterns[1]["count"]


class TestMakeSuggestion:
    def _make_pattern(self, llm: str, analyst: str) -> dict:
        return {
            "title_pattern": "Antivirus update",
            "llm_verdict": llm,
            "analyst_verdict": analyst,
            "count": 5,
            "sample_title": "Antivirus definition update completed",
            "source": "wazuh",
        }

    def test_fp_suggests_ignore(self):
        pattern = self._make_pattern("TRUE_POSITIVE", "FALSE_POSITIVE")
        suggestion = _make_suggestion(pattern)
        assert suggestion["type"] == "ignore"
        assert suggestion["rule"] is not None

    def test_tp_escalation_suggests_context(self):
        pattern = self._make_pattern("NEEDS_REVIEW", "TRUE_POSITIVE")
        suggestion = _make_suggestion(pattern)
        assert suggestion["type"] == "context"


class TestAppendToIgnore:
    def test_creates_file_if_not_exists(self, tmp_path):
        path = tmp_path / ".solsocignore"
        _append_to_ignore('title:"Test alert"', path)
        assert path.exists()
        assert 'title:"Test alert"' in path.read_text()

    def test_appends_to_existing(self, tmp_path):
        path = tmp_path / ".solsocignore"
        path.write_text('title:"Existing rule"\n')
        _append_to_ignore('title:"New rule"', path)
        content = path.read_text()
        assert 'title:"Existing rule"' in content
        assert 'title:"New rule"' in content

    def test_does_not_duplicate(self, tmp_path):
        path = tmp_path / ".solsocignore"
        _append_to_ignore('title:"Test alert"', path)
        _append_to_ignore('title:"Test alert"', path)
        content = path.read_text()
        assert content.count('title:"Test alert"') == 1

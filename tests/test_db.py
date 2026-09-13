from __future__ import annotations

import pytest
from pathlib import Path

from solsoc.db.store import init_db, save_session, get_stats
from solsoc.triage.models import TriageResult


def _make_result(alert_id: str, verdict: str, severity: str = "HIGH", mitre: str | None = None) -> TriageResult:
    return TriageResult(
        alert_id=alert_id,
        alert_title=f"Alert {alert_id}",
        verdict=verdict,
        severity=severity,
        reason="Test reason",
        reasoning="Test reasoning",
        recommended_action="Test action",
        confidence_score=85,
        mitre_technique=mitre,
        provider="mock",
    )


class TestDBStore:
    def test_init_creates_tables(self, tmp_path):
        db = tmp_path / "test.db"
        init_db(db_path=db)
        assert db.exists()

    def test_save_session(self, tmp_path):
        db = tmp_path / "test.db"
        results = [
            _make_result("a1", "TRUE_POSITIVE"),
            _make_result("a2", "FALSE_POSITIVE"),
        ]
        session_id = save_session(results, provider="mock", siem="wazuh", db_path=db)
        assert session_id == 1

    def test_get_stats_empty(self, tmp_path):
        db = tmp_path / "test.db"
        stats = get_stats(db_path=db)
        assert stats["runs"] == 0
        assert stats["total"] == 0

    def test_get_stats_after_save(self, tmp_path):
        db = tmp_path / "test.db"
        results = [
            _make_result("a1", "TRUE_POSITIVE", mitre="T1110 - Brute Force"),
            _make_result("a2", "FALSE_POSITIVE"),
            _make_result("a3", "NEEDS_REVIEW"),
        ]
        save_session(results, provider="mock", siem="wazuh", db_path=db)
        stats = get_stats(db_path=db)
        assert stats["runs"] == 1
        assert stats["total"] == 3
        assert stats["tp"] == 1
        assert stats["fp"] == 1
        assert stats["review"] == 1

    def test_top_mitre(self, tmp_path):
        db = tmp_path / "test.db"
        results = [
            _make_result("a1", "TRUE_POSITIVE", mitre="T1110 - Brute Force"),
            _make_result("a2", "TRUE_POSITIVE", mitre="T1110 - Brute Force"),
            _make_result("a3", "TRUE_POSITIVE", mitre="T1059 - Command Line"),
        ]
        save_session(results, provider="mock", db_path=db)
        stats = get_stats(db_path=db)
        assert stats["top_mitre"][0]["technique"] == "T1110 - Brute Force"
        assert stats["top_mitre"][0]["count"] == 2

    def test_multiple_sessions(self, tmp_path):
        db = tmp_path / "test.db"
        save_session([_make_result("a1", "TRUE_POSITIVE")], provider="mock", siem="wazuh", db_path=db)
        save_session([_make_result("a2", "FALSE_POSITIVE")], provider="mock", siem="sentinel", db_path=db)
        stats = get_stats(db_path=db)
        assert stats["runs"] == 2
        assert stats["total"] == 2

    def test_filter_by_siem(self, tmp_path):
        db = tmp_path / "test.db"
        save_session([_make_result("a1", "TRUE_POSITIVE")], provider="mock", siem="wazuh", db_path=db)
        save_session([_make_result("a2", "FALSE_POSITIVE")], provider="mock", siem="sentinel", db_path=db)
        stats = get_stats(siem="wazuh", db_path=db)
        assert stats["runs"] == 1
        assert stats["tp"] == 1

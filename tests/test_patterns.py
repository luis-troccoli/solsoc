from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from solsoc.triage.patterns import (
    AttackPattern,
    _get_stage,
    _technique_id,
    detect_patterns,
)


def _ts(days_ago: float = 0) -> str:
    dt = datetime.now(timezone.utc) - timedelta(days=days_ago)
    return dt.isoformat()


def _setup_db(tmp_path: Path, sessions: list[list[dict]]) -> Path:
    """Create a test SQLite DB with sessions and results."""
    db = tmp_path / "test.db"
    con = sqlite3.connect(str(db))
    con.executescript("""
        CREATE TABLE triage_sessions (
            id INTEGER PRIMARY KEY, run_at TEXT, provider TEXT,
            siem TEXT, total INTEGER, tp INTEGER, fp INTEGER, review INTEGER
        );
        CREATE TABLE triage_results (
            id INTEGER PRIMARY KEY, session_id INTEGER,
            alert_id TEXT, alert_title TEXT, verdict TEXT,
            analyst_verdict TEXT, severity TEXT, confidence INTEGER,
            mitre_technique TEXT, reason TEXT, reasoning TEXT,
            provider TEXT, run_at TEXT
        );
    """)
    for i, session_results in enumerate(sessions, 1):
        ts = _ts(len(sessions) - i)
        con.execute(
            "INSERT INTO triage_sessions VALUES (?,?,?,?,?,?,?,?)",
            (i, ts, "mock", "wazuh", len(session_results), len(session_results), 0, 0)
        )
        for j, r in enumerate(session_results):
            con.execute(
                "INSERT INTO triage_results VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (None, i, f"a{i}{j}", r["title"], "TRUE_POSITIVE", None,
                 r.get("severity", "HIGH"), 85, r["mitre"], "reason", "reasoning", "mock", ts)
            )
    con.commit()
    con.close()
    return db


class TestTechniqueId:
    def test_extracts_id(self):
        assert _technique_id("T1110.001 - Brute Force") == "T1110"

    def test_returns_none_for_none(self):
        assert _technique_id(None) is None


class TestGetStage:
    def test_initial_access(self):
        assert _get_stage("T1190") == "Initial Access"

    def test_lateral_movement(self):
        assert _get_stage("T1021") == "Lateral Movement"

    def test_unknown_returns_none(self):
        assert _get_stage("T9999") is None


class TestDetectPatterns:
    def test_detects_pattern_across_sessions(self, tmp_path):
        db = _setup_db(tmp_path, [
            [{"title": "SQL injection", "mitre": "T1190 - Exploit Public-Facing Application"}],
            [{"title": "Lateral movement", "mitre": "T1021 - Remote Services"}],
        ])
        patterns = detect_patterns(db, days=30, min_techniques=2, min_sessions=2)
        assert len(patterns) == 1
        assert len(patterns[0].sessions) == 2

    def test_no_pattern_single_session(self, tmp_path):
        db = _setup_db(tmp_path, [
            [
                {"title": "SQL injection", "mitre": "T1190 - Exploit"},
                {"title": "Lateral movement", "mitre": "T1021 - Remote Services"},
            ]
        ])
        patterns = detect_patterns(db, days=30, min_techniques=2, min_sessions=2)
        assert len(patterns) == 0

    def test_no_pattern_single_technique_family(self, tmp_path):
        db = _setup_db(tmp_path, [
            [{"title": "Brute force 1", "mitre": "T1110.001 - Password Guessing"}],
            [{"title": "Brute force 2", "mitre": "T1110.002 - Password Cracking"}],
        ])
        patterns = detect_patterns(db, days=30, min_techniques=2, min_sessions=2)
        assert len(patterns) == 0

    def test_empty_db_returns_empty(self, tmp_path):
        db = _setup_db(tmp_path, [])
        patterns = detect_patterns(db, days=30)
        assert patterns == []

    def test_nonexistent_db_returns_empty(self, tmp_path):
        patterns = detect_patterns(tmp_path / "nonexistent.db", days=30)
        assert patterns == []

    def test_pattern_has_correct_alert_count(self, tmp_path):
        db = _setup_db(tmp_path, [
            [
                {"title": "Alert A", "mitre": "T1190 - Exploit"},
                {"title": "Alert B", "mitre": "T1078 - Valid Accounts"},
            ],
            [{"title": "Alert C", "mitre": "T1021 - Lateral Movement"}],
        ])
        patterns = detect_patterns(db, days=30, min_techniques=2, min_sessions=2)
        assert len(patterns) == 1
        assert patterns[0].alert_count == 3

    def test_severity_is_highest(self, tmp_path):
        db = _setup_db(tmp_path, [
            [{"title": "A", "mitre": "T1190 - Exploit", "severity": "CRITICAL"}],
            [{"title": "B", "mitre": "T1021 - Lateral", "severity": "LOW"}],
        ])
        patterns = detect_patterns(db, days=30, min_techniques=2, min_sessions=2)
        assert patterns[0].severity == "CRITICAL"

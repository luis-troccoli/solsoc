from __future__ import annotations

from pathlib import Path

import pytest

from solsoc.db.watchlist import (
    WATCHLIST_THRESHOLD,
    _decayed_score,
    get_entity_history,
    get_scores,
    update_scores,
)
from solsoc.triage.models import Alert, TriageResult


def _make_alert(alert_id: str, raw: dict | None = None) -> Alert:
    return Alert(id=alert_id, title=f"Alert {alert_id}", raw=raw or {})


def _make_result(
    alert_id: str,
    verdict: str = "TRUE_POSITIVE",
    severity: str = "HIGH",
    title: str = "Brute force",
) -> TriageResult:
    return TriageResult(
        alert_id=alert_id,
        alert_title=title,
        verdict=verdict,
        severity=severity,
        reason="Test",
        reasoning="Test reasoning",
        recommended_action="Take action",
        confidence_score=85,
        mitre_technique=None,
        provider="mock",
    )


class TestDecayedScore:
    def test_no_decay_at_zero_days(self):
        assert _decayed_score(100, 0) == 100.0

    def test_half_at_30_days(self):
        assert abs(_decayed_score(100, 30) - 50.0) < 0.1

    def test_quarter_at_60_days(self):
        assert abs(_decayed_score(100, 60) - 25.0) < 0.1


class TestUpdateScores:
    def test_tp_adds_score(self, tmp_path):
        db = tmp_path / "test.db"
        alert = _make_alert("a1", raw={"hostname": "web-01"})
        result = _make_result("a1", verdict="TRUE_POSITIVE", severity="HIGH")
        update_scores([result], alerts=[alert], db_path=db)
        scores = get_scores(db_path=db)
        assert any(s["entity_name"] == "web-01" for s in scores)

    def test_fp_does_not_add_score(self, tmp_path):
        db = tmp_path / "test.db"
        alert = _make_alert("a1", raw={"hostname": "web-01"})
        result = _make_result("a1", verdict="FALSE_POSITIVE")
        update_scores([result], alerts=[alert], db_path=db)
        scores = get_scores(db_path=db)
        assert not any(s["entity_name"] == "web-01" for s in scores)

    def test_critical_scores_higher_than_low(self, tmp_path):
        db = tmp_path / "test.db"
        a1 = _make_alert("a1", raw={"hostname": "host-critical"})
        a2 = _make_alert("a2", raw={"hostname": "host-low"})
        r1 = _make_result("a1", severity="CRITICAL")
        r2 = _make_result("a2", severity="LOW")
        update_scores([r1, r2], alerts=[a1, a2], db_path=db)
        scores = {s["entity_name"]: s["score"] for s in get_scores(db_path=db)}
        assert scores["host-critical"] > scores["host-low"]

    def test_user_extracted_from_raw(self, tmp_path):
        db = tmp_path / "test.db"
        alert = _make_alert("a1", raw={"username": "john.smith"})
        result = _make_result("a1")
        update_scores([result], alerts=[alert], db_path=db)
        scores = get_scores(db_path=db, entity_type="user")
        assert any(s["entity_name"] == "john.smith" for s in scores)


class TestGetScores:
    def test_watchlist_flag_above_threshold(self, tmp_path):
        db = tmp_path / "test.db"
        alerts = [_make_alert(f"a{i}", raw={"hostname": "bad-host"}) for i in range(5)]
        results = [_make_result(f"a{i}", severity="CRITICAL") for i in range(5)]
        update_scores(results, alerts=alerts, db_path=db)
        scores = get_scores(db_path=db)
        bad_host = next(s for s in scores if s["entity_name"] == "bad-host")
        assert bad_host["on_watchlist"] is True

    def test_below_threshold_not_on_watchlist(self, tmp_path):
        db = tmp_path / "test.db"
        alert = _make_alert("a1", raw={"hostname": "clean-host"})
        result = _make_result("a1", severity="LOW")
        update_scores([result], alerts=[alert], db_path=db)
        scores = get_scores(db_path=db)
        clean_host = next(s for s in scores if s["entity_name"] == "clean-host")
        assert clean_host["on_watchlist"] is False

    def test_top_filter(self, tmp_path):
        db = tmp_path / "test.db"
        for i in range(5):
            alert = _make_alert(f"a{i}", raw={"hostname": f"host-{i:02d}"})
            result = _make_result(f"a{i}")
            update_scores([result], alerts=[alert], db_path=db)
        scores = get_scores(db_path=db, top=3)
        assert len(scores) == 3

    def test_sorted_by_score_descending(self, tmp_path):
        db = tmp_path / "test.db"
        a1 = _make_alert("a1", raw={"hostname": "host-high"})
        a2 = _make_alert("a2", raw={"hostname": "host-low"})
        update_scores([_make_result("a1", severity="CRITICAL")], alerts=[a1], db_path=db)
        update_scores([_make_result("a2", severity="LOW")], alerts=[a2], db_path=db)
        scores = get_scores(db_path=db)
        assert scores[0]["score"] >= scores[-1]["score"]


class TestGetEntityHistory:
    def test_returns_history(self, tmp_path):
        db = tmp_path / "test.db"
        alert = _make_alert("a1", raw={"hostname": "web-01"})
        result = _make_result("a1", title="SQL injection")
        update_scores([result], alerts=[alert], db_path=db)
        history = get_entity_history("web-01", db_path=db)
        assert len(history) == 1
        assert history[0]["alert_title"] == "SQL injection"

    def test_empty_for_unknown_entity(self, tmp_path):
        db = tmp_path / "test.db"
        history = get_entity_history("unknown-host", db_path=db)
        assert history == []

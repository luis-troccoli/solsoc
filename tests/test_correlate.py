from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from solsoc.triage.correlate import (
    CorrelatedIncident,
    _extract_host,
    _extract_user,
    _mitre_family,
    correlate_alerts,
)
from solsoc.triage.models import Alert, TriageResult


def _make_alert(
    alert_id: str,
    title: str = "Test alert",
    timestamp: str | None = None,
    raw: dict | None = None,
) -> Alert:
    return Alert(id=alert_id, title=title, timestamp=timestamp, raw=raw or {})


def _make_result(alert_id: str, verdict: str = "TRUE_POSITIVE", severity: str = "HIGH") -> TriageResult:
    return TriageResult(
        alert_id=alert_id,
        alert_title=f"Alert {alert_id}",
        verdict=verdict,
        severity=severity,
        reason="Test",
        reasoning="Test reasoning",
        recommended_action="Take action",
        confidence_score=85,
        mitre_technique="T1110.001 - Brute Force: Password Guessing",
        provider="mock",
    )


def _ts(minutes_ago: int = 0) -> str:
    dt = datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)
    return dt.isoformat()


class TestExtractHost:
    def test_extracts_from_raw(self):
        alert = _make_alert("a1", raw={"hostname": "web-server-01"})
        assert _extract_host(alert) == "web-server-01"

    def test_extracts_host_key(self):
        alert = _make_alert("a1", raw={"host": "DB-PROD"})
        assert _extract_host(alert) == "db-prod"

    def test_returns_none_when_missing(self):
        alert = _make_alert("a1")
        assert _extract_host(alert) is None


class TestExtractUser:
    def test_extracts_from_raw(self):
        alert = _make_alert("a1", raw={"username": "john.smith"})
        assert _extract_user(alert) == "john.smith"

    def test_ignores_system(self):
        alert = _make_alert("a1", raw={"user": "SYSTEM"})
        assert _extract_user(alert) is None

    def test_returns_none_when_missing(self):
        alert = _make_alert("a1")
        assert _extract_user(alert) is None


class TestMitreFamily:
    def test_extracts_top_level(self):
        assert _mitre_family("T1110.001 - Brute Force: Password Guessing") == "T1110"

    def test_extracts_without_subtechnique(self):
        assert _mitre_family("T1059 - Command Line") == "T1059"

    def test_returns_none_for_none(self):
        assert _mitre_family(None) is None


class TestCorrelateAlerts:
    def test_groups_by_same_host(self):
        alerts = [
            _make_alert("a1", raw={"hostname": "web-01"}, timestamp=_ts(5)),
            _make_alert("a2", raw={"hostname": "web-01"}, timestamp=_ts(3)),
            _make_alert("a3", raw={"hostname": "db-01"}, timestamp=_ts(2)),
        ]
        results = [_make_result("a1"), _make_result("a2"), _make_result("a3")]
        incidents, uncorrelated = correlate_alerts(alerts, results, window_minutes=15)
        assert len(incidents) == 1
        assert len(incidents[0].alerts) == 2
        assert len(uncorrelated) == 1

    def test_groups_by_same_user(self):
        alerts = [
            _make_alert("a1", raw={"username": "john"}, timestamp=_ts(5)),
            _make_alert("a2", raw={"username": "john"}, timestamp=_ts(3)),
        ]
        results = [_make_result("a1"), _make_result("a2")]
        incidents, uncorrelated = correlate_alerts(alerts, results, window_minutes=15)
        assert len(incidents) == 1
        assert len(uncorrelated) == 0

    def test_respects_time_window(self):
        alerts = [
            _make_alert("a1", raw={"hostname": "web-01"}, timestamp=_ts(0)),
            _make_alert("a2", raw={"hostname": "web-01"}, timestamp=_ts(30)),
        ]
        results = [_make_result("a1"), _make_result("a2")]
        incidents, uncorrelated = correlate_alerts(alerts, results, window_minutes=15)
        assert len(incidents) == 0
        assert len(uncorrelated) == 2

    def test_no_host_no_user_not_correlated(self):
        alerts = [_make_alert("a1", timestamp=_ts(1)), _make_alert("a2", timestamp=_ts(2))]
        results = [_make_result("a1"), _make_result("a2")]
        incidents, uncorrelated = correlate_alerts(alerts, results, window_minutes=15)
        assert len(incidents) == 0
        assert len(uncorrelated) == 2

    def test_incident_severity_is_highest(self):
        alerts = [
            _make_alert("a1", raw={"hostname": "web-01"}, timestamp=_ts(1)),
            _make_alert("a2", raw={"hostname": "web-01"}, timestamp=_ts(2)),
        ]
        results = [_make_result("a1", severity="CRITICAL"), _make_result("a2", severity="LOW")]
        incidents, _ = correlate_alerts(alerts, results, window_minutes=15)
        assert incidents[0].severity == "CRITICAL"

    def test_empty_alerts_returns_empty(self):
        incidents, uncorrelated = correlate_alerts([], [], window_minutes=15)
        assert incidents == []
        assert uncorrelated == []

    def test_single_alert_not_correlated(self):
        alerts = [_make_alert("a1", raw={"hostname": "web-01"}, timestamp=_ts(1))]
        results = [_make_result("a1")]
        incidents, uncorrelated = correlate_alerts(alerts, results, window_minutes=15)
        assert len(incidents) == 0
        assert len(uncorrelated) == 1

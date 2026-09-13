from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from solsoc.triage.models import Alert
from solsoc.triage.since import filter_since, parse_since


def _make_alert(alert_id: str, timestamp: str | None) -> Alert:
    return Alert(id=alert_id, title=f"Alert {alert_id}", timestamp=timestamp)


def _ts(hours_ago: float) -> str:
    dt = datetime.now(timezone.utc) - timedelta(hours=hours_ago)
    return dt.isoformat()


class TestParseSince:
    def test_parses_hours(self):
        cutoff = parse_since("8h")
        expected = datetime.now(timezone.utc) - timedelta(hours=8)
        assert abs((cutoff - expected).total_seconds()) < 2

    def test_parses_minutes(self):
        cutoff = parse_since("30m")
        expected = datetime.now(timezone.utc) - timedelta(minutes=30)
        assert abs((cutoff - expected).total_seconds()) < 2

    def test_parses_days(self):
        cutoff = parse_since("2d")
        expected = datetime.now(timezone.utc) - timedelta(days=2)
        assert abs((cutoff - expected).total_seconds()) < 2

    def test_parses_decimal(self):
        cutoff = parse_since("1.5h")
        expected = datetime.now(timezone.utc) - timedelta(hours=1.5)
        assert abs((cutoff - expected).total_seconds()) < 2

    def test_invalid_raises(self):
        with pytest.raises(ValueError, match="Could not parse"):
            parse_since("8hours")

    def test_invalid_unit_raises(self):
        with pytest.raises(ValueError):
            parse_since("8x")


class TestFilterSince:
    def test_keeps_recent_alerts(self):
        alerts = [
            _make_alert("a1", _ts(2)),   # 2 hours ago — within 8h
            _make_alert("a2", _ts(5)),   # 5 hours ago — within 8h
        ]
        result = filter_since(alerts, "8h")
        assert len(result) == 2

    def test_drops_old_alerts(self):
        alerts = [
            _make_alert("a1", _ts(2)),    # 2 hours ago — within 8h
            _make_alert("a2", _ts(10)),   # 10 hours ago — outside 8h
        ]
        result = filter_since(alerts, "8h")
        assert len(result) == 1
        assert result[0].id == "a1"

    def test_no_timestamp_always_included(self):
        alerts = [_make_alert("a1", None)]
        result = filter_since(alerts, "8h")
        assert len(result) == 1

    def test_since_15h_shift_handoff(self):
        """Simulates analyst arriving after a 15h shift."""
        alerts = [
            _make_alert("recent", _ts(3)),     # 3h ago — within 15h
            _make_alert("old", _ts(16)),        # 16h ago — outside 15h
        ]
        result = filter_since(alerts, "15h")
        assert len(result) == 1
        assert result[0].id == "recent"

    def test_empty_list(self):
        assert filter_since([], "8h") == []

    def test_all_within_range(self):
        alerts = [_make_alert(f"a{i}", _ts(i)) for i in range(1, 6)]
        result = filter_since(alerts, "10h")
        assert len(result) == 5

    def test_none_within_range(self):
        alerts = [_make_alert(f"a{i}", _ts(i + 20)) for i in range(1, 4)]
        result = filter_since(alerts, "8h")
        assert len(result) == 0

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from solsoc.triage.models import Alert
from solsoc.triage.timefilter import filter_by_time, parse_time

_TODAY = datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _make_alert(alert_id: str, timestamp: str | None) -> Alert:
    return Alert(id=alert_id, title=f"Alert {alert_id}", timestamp=timestamp)


class TestParseTime:
    def test_parses_12h_am(self):
        dt = parse_time("8:00am")
        assert dt.hour == 8
        assert dt.minute == 0

    def test_parses_12h_pm(self):
        dt = parse_time("2:30pm")
        assert dt.hour == 14
        assert dt.minute == 30

    def test_parses_24h(self):
        dt = parse_time("14:30")
        assert dt.hour == 14
        assert dt.minute == 30

    def test_parses_with_date(self):
        dt = parse_time("2026-09-10 8:00am")
        assert dt.year == 2026
        assert dt.month == 9
        assert dt.day == 10
        assert dt.hour == 8

    def test_invalid_raises(self):
        with pytest.raises(ValueError, match="Could not parse time"):
            parse_time("not-a-time")


class TestFilterByTime:
    def test_no_filters_returns_all(self):
        alerts = [_make_alert("a1", f"{_TODAY}T10:00:00Z")]
        result = filter_by_time(alerts, None, None)
        assert len(result) == 1

    def test_from_filter(self):
        alerts = [
            _make_alert("a1", f"{_TODAY}T06:00:00Z"),
            _make_alert("a2", f"{_TODAY}T10:00:00Z"),
        ]
        result = filter_by_time(alerts, "8:00am", None)
        assert len(result) == 1
        assert result[0].id == "a2"

    def test_to_filter(self):
        alerts = [
            _make_alert("a1", f"{_TODAY}T06:00:00Z"),
            _make_alert("a2", f"{_TODAY}T10:00:00Z"),
        ]
        result = filter_by_time(alerts, None, "8:00am")
        assert len(result) == 1
        assert result[0].id == "a1"

    def test_range_filter(self):
        alerts = [
            _make_alert("a1", f"{_TODAY}T06:00:00Z"),
            _make_alert("a2", f"{_TODAY}T10:00:00Z"),
            _make_alert("a3", f"{_TODAY}T18:00:00Z"),
        ]
        result = filter_by_time(alerts, "8:00am", "4:00pm")
        assert len(result) == 1
        assert result[0].id == "a2"

    def test_no_timestamp_always_included(self):
        alerts = [_make_alert("a1", None)]
        result = filter_by_time(alerts, "8:00am", "4:00pm")
        assert len(result) == 1

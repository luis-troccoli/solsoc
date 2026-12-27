from __future__ import annotations

from unittest.mock import MagicMock
from solsoc.integrations.multi import fetch_all
from solsoc.triage.models import Alert


def _make_integration(name: str, alerts: list[Alert]) -> MagicMock:
    integration = MagicMock()
    integration.name = name
    integration.fetch_alerts.return_value = alerts
    return integration


def _make_alert(alert_id: str) -> Alert:
    return Alert(id=alert_id, title=f"Alert {alert_id}")


class TestFetchAll:
    def test_fetches_from_single_siem(self):
        alerts = [_make_alert("a1"), _make_alert("a2")]
        integration = _make_integration("wazuh", alerts)
        result = fetch_all([integration], limit=10)
        assert len(result) == 2

    def test_fetches_from_multiple_siems(self):
        wazuh = _make_integration("wazuh", [_make_alert("w1"), _make_alert("w2")])
        sentinel = _make_integration("sentinel", [_make_alert("s1"), _make_alert("s2")])
        result = fetch_all([wazuh, sentinel], limit=10)
        assert len(result) == 4

    def test_deduplicates_by_id(self):
        wazuh = _make_integration("wazuh", [_make_alert("shared-001")])
        sentinel = _make_integration("sentinel", [_make_alert("shared-001")])
        result = fetch_all([wazuh, sentinel], limit=10)
        assert len(result) == 1

    def test_failed_siem_does_not_break_others(self):
        good = _make_integration("wazuh", [_make_alert("a1")])
        bad = _make_integration("sentinel", [])
        bad.fetch_alerts.side_effect = Exception("Connection failed")
        result = fetch_all([good, bad], limit=10)
        assert len(result) == 1
        assert result[0].id == "a1"

    def test_empty_siems_returns_empty(self):
        integration = _make_integration("wazuh", [])
        result = fetch_all([integration], limit=10)
        assert result == []

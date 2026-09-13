from __future__ import annotations

import pytest
from pathlib import Path

from solsoc.triage.models import Alert
from solsoc.triage.ignore import apply_ignore, _parse_rules, _alert_matches_rule


def _make_alert(id="a1", title="Test alert", source=None, severity=None) -> Alert:
    return Alert(id=id, title=title, source=source, severity=severity)


class TestParseRules:
    def test_parses_title_rule(self):
        rules = _parse_rules('title:"Antivirus definition update"')
        assert len(rules) == 1
        assert rules[0]["title"] == "Antivirus definition update"

    def test_parses_multiple_fields(self):
        rules = _parse_rules('title:"User login success" source:jump-host-01')
        assert rules[0]["title"] == "User login success"
        assert rules[0]["source"] == "jump-host-01"

    def test_parses_id_rule(self):
        rules = _parse_rules('id:wazuh-001')
        assert rules[0]["id"] == "wazuh-001"

    def test_ignores_comments(self):
        rules = _parse_rules('# This is a comment\ntitle:Test')
        assert len(rules) == 1

    def test_ignores_blank_lines(self):
        rules = _parse_rules('\n\ntitle:Test\n\n')
        assert len(rules) == 1

    def test_multiple_rules(self):
        rules = _parse_rules('title:AV update\ntitle:Login success')
        assert len(rules) == 2


class TestAlertMatchesRule:
    def test_matches_title_substring(self):
        alert = _make_alert(title="Antivirus definition update completed")
        assert _alert_matches_rule(alert, {"title": "Antivirus"})

    def test_no_match_title(self):
        alert = _make_alert(title="Brute force attack")
        assert not _alert_matches_rule(alert, {"title": "Antivirus"})

    def test_matches_source(self):
        alert = _make_alert(source="Wazuh (jump-host-01)")
        assert _alert_matches_rule(alert, {"source": "jump-host-01"})

    def test_matches_id_exact(self):
        alert = _make_alert(id="wazuh-001")
        assert _alert_matches_rule(alert, {"id": "wazuh-001"})

    def test_no_match_id(self):
        alert = _make_alert(id="wazuh-002")
        assert not _alert_matches_rule(alert, {"id": "wazuh-001"})

    def test_all_fields_must_match(self):
        alert = _make_alert(title="Login success", source="Wazuh")
        assert _alert_matches_rule(alert, {"title": "Login", "source": "Wazuh"})
        assert not _alert_matches_rule(alert, {"title": "Login", "source": "Splunk"})


class TestApplyIgnore:
    def test_no_ignore_file_returns_all(self, tmp_path):
        alerts = [_make_alert("a1"), _make_alert("a2")]
        result, ignored = apply_ignore(alerts, ignore_path=tmp_path / ".solsocignore")
        assert len(result) == 2
        assert ignored == 0

    def test_ignores_matching_alerts(self, tmp_path):
        ignore_file = tmp_path / ".solsocignore"
        ignore_file.write_text("title:Antivirus\n")
        alerts = [
            _make_alert("a1", title="Antivirus definition update"),
            _make_alert("a2", title="Brute force attack"),
        ]
        result, ignored = apply_ignore(alerts, ignore_path=ignore_file)
        assert len(result) == 1
        assert result[0].id == "a2"
        assert ignored == 1

    def test_empty_ignore_file_returns_all(self, tmp_path):
        ignore_file = tmp_path / ".solsocignore"
        ignore_file.write_text("# just a comment\n")
        alerts = [_make_alert("a1"), _make_alert("a2")]
        result, ignored = apply_ignore(alerts, ignore_path=ignore_file)
        assert len(result) == 2
        assert ignored == 0

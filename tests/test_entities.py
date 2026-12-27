from __future__ import annotations

from pathlib import Path

import pytest

from solsoc.db.store import get_stats, save_session
from solsoc.db.watchlist import get_scores, get_watchlist_context, update_scores
from solsoc.parsers.auto import detect_and_parse
from solsoc.triage.correlate import _extract_host, _extract_user, correlate_alerts
from solsoc.triage.models import Alert, TriageResult

EXAMPLE = Path(__file__).parent.parent / "examples" / "wazuh_alerts.json"


def _tp(alert):
    return TriageResult(alert_id=alert.id, alert_title=alert.title, verdict="TRUE_POSITIVE", severity="CRITICAL",
                        reason="r", recommended_action="a", confidence_score=90, provider="test")


@pytest.fixture
def wazuh():
    return detect_and_parse(EXAMPLE.read_text(encoding="utf-8"), hint="json")


def test_wazuh_alerts_on_one_host_become_one_incident(wazuh):
    incidents, _ = correlate_alerts(wazuh, [_tp(a) for a in wazuh])
    assert [(i.host, len(i.alerts)) for i in incidents] == [("web-server-01", 3)]


def test_wazuh_hosts_and_users_reach_the_watchlist(wazuh, tmp_path):
    db = tmp_path / "s.db"
    update_scores([_tp(a) for a in wazuh], alerts=wazuh, db_path=db)
    names = {(s["entity_type"], s["entity_name"]) for s in get_scores(db_path=db)}
    assert {("host", "web-server-01"), ("host", "endpoint-hr-05"), ("user", "admin"), ("user", "jsmith")} <= names
    # Host only in the nested field, not in the title or description
    alert = Alert(id="n", title="New alert", raw={"agent": {"name": "Web-Server-01"}})
    assert "web-server-01 is on the watchlist" in (get_watchlist_context([alert], db_path=db) or "")


@pytest.mark.parametrize("raw, host, user", [
    ({"agent": {"name": "WEB-01"}, "data": {"srcuser": "alice", "dstuser": "root"}}, "web-01", "root"),
    ({"agent": {"name": "dc-01"}, "data": {"win": {"eventdata": {"targetUserName": "Bob"}}}}, "dc-01", "bob"),
    ({"host": {"name": "ecs-01"}, "user": {"name": "carol"}}, "ecs-01", "carol"),
    ({"agent.name": "flat-01", "user.name": "dave"}, "flat-01", "dave"),
    ({"agent": "text", "data": None, "user": "SYSTEM"}, None, None),
])
def test_nested_fields(raw, host, user):
    alert = Alert(id="1", title="t", raw=raw)
    assert (_extract_host(alert), _extract_user(alert)) == (host, user)


@pytest.mark.parametrize("typed", ["wazuh", "WAZUH", "Wazuh"])
def test_stats_siem_filter_ignores_case(wazuh, tmp_path, typed):
    db = tmp_path / "s.db"
    save_session([_tp(wazuh[0])], "test", siem="WAZUH", db_path=db)  # the label `solsoc pull wazuh` stores
    stats = get_stats(siem=typed, db_path=db)
    assert (stats["runs"], stats["tp"], len(stats["top_mitre"])) == (1, 1, 0)
    assert get_stats(siem="splunk", db_path=db)["runs"] == 0

from __future__ import annotations
import pytest
from unittest.mock import MagicMock, patch
from solsoc.integrations.wazuh import WazuhIntegration
from solsoc.integrations.splunk import SplunkIntegration
from solsoc.integrations.sentinel import SentinelIntegration
from solsoc.triage.models import Alert


WAZUH_ITEM = {
    "id": "1748392010.12345",
    "timestamp": "2026-09-10T02:14:33.812Z",
    "rule": {
        "id": "5710",
        "description": "Multiple authentication failures",
        "level": 10,
    },
    "agent": {"id": "003", "name": "web-server-01"},
    "manager": {"name": "wazuh-manager"},
    "full_log": "sshd: Multiple authentication failures from 203.0.113.45",
}

SPLUNK_ITEM = {
    "_cd": "splunk-001",
    "_time": "2026-09-10T03:01:00Z",
    "title": "Brute force login attempt",
    "description": "50 failed logins for admin from 203.0.113.99",
    "severity": "high",
    "source": "Splunk",
}


class TestWazuhNormalize:
    def setup_method(self):
        self.integration = WazuhIntegration(
            url="https://fake", username="user", password="pass"
        )

    def test_normalizes_id(self):
        alert = self.integration._normalize(WAZUH_ITEM)
        assert alert.id == "1748392010.12345"

    def test_normalizes_title_from_rule_description(self):
        alert = self.integration._normalize(WAZUH_ITEM)
        assert alert.title == "Multiple authentication failures"

    def test_maps_level_10_to_high(self):
        alert = self.integration._normalize(WAZUH_ITEM)
        assert alert.severity == "HIGH"

    def test_source_is_wazuh_not_manager_hostname(self):
        alert = self.integration._normalize(WAZUH_ITEM)
        assert alert.source == "Wazuh"

    def test_timestamp_preserved(self):
        alert = self.integration._normalize(WAZUH_ITEM)
        assert alert.timestamp == "2026-09-10T02:14:33.812Z"

    def test_raw_preserved(self):
        alert = self.integration._normalize(WAZUH_ITEM)
        assert alert.raw == WAZUH_ITEM

    def test_level_1_to_informational(self):
        item = {**WAZUH_ITEM, "rule": {"level": 1, "description": "Test"}}
        alert = self.integration._normalize(item)
        assert alert.severity == "INFORMATIONAL"

    def test_level_15_to_critical(self):
        item = {**WAZUH_ITEM, "rule": {"level": 15, "description": "Test"}}
        alert = self.integration._normalize(item)
        assert alert.severity == "CRITICAL"

    def test_missing_id_generates_uuid(self):
        item = {k: v for k, v in WAZUH_ITEM.items() if k != "id"}
        alert = self.integration._normalize(item)
        assert alert.id != ""
        assert len(alert.id) > 0


class TestSplunkNormalize:
    def setup_method(self):
        self.integration = SplunkIntegration(
            url="https://fake:8089", username="user", password="pass"
        )

    def test_normalizes_id(self):
        alert = self.integration._normalize(SPLUNK_ITEM)
        assert alert.id == "splunk-001"

    def test_normalizes_title(self):
        alert = self.integration._normalize(SPLUNK_ITEM)
        assert alert.title == "Brute force login attempt"

    def test_maps_high_severity(self):
        alert = self.integration._normalize(SPLUNK_ITEM)
        assert alert.severity == "HIGH"

    def test_maps_critical_severity(self):
        item = {**SPLUNK_ITEM, "severity": "critical"}
        alert = self.integration._normalize(item)
        assert alert.severity == "CRITICAL"

    def test_maps_info_severity(self):
        item = {**SPLUNK_ITEM, "severity": "info"}
        alert = self.integration._normalize(item)
        assert alert.severity == "INFORMATIONAL"

    def test_unknown_severity_defaults_medium(self):
        item = {**SPLUNK_ITEM, "severity": "unknown_value"}
        alert = self.integration._normalize(item)
        assert alert.severity == "MEDIUM"

    def test_source_is_splunk(self):
        alert = self.integration._normalize(SPLUNK_ITEM)
        assert alert.source == "Splunk"

    def test_timestamp_preserved(self):
        alert = self.integration._normalize(SPLUNK_ITEM)
        assert alert.timestamp == "2026-09-10T03:01:00Z"

    def test_raw_preserved(self):
        alert = self.integration._normalize(SPLUNK_ITEM)
        assert alert.raw == SPLUNK_ITEM

    def test_missing_id_generates_uuid(self):
        item = {k: v for k, v in SPLUNK_ITEM.items() if k not in ("_cd", "event_id", "id")}
        alert = self.integration._normalize(item)
        assert alert.id != ""


class TestSentinelNormalize:
    def setup_method(self):
        self.integration = SentinelIntegration(
            subscription_id="sub-123",
            resource_group="rg-test",
            workspace_name="ws-test",
        )

    def _mock_incident(self, **overrides):
        """Shape of a real REST response item (Incidents - List, Microsoft Learn)."""
        return {
            "name": overrides.get("name", "sentinel-001"),
            "id": overrides.get("id", "/subscriptions/sub-123/incidents/sentinel-001"),
            "properties": {
                "title": overrides.get("title", "Suspicious sign-in"),
                "description": overrides.get("description", "Sign-in from unusual location"),
                "severity": overrides.get("severity", "High"),
                "createdTimeUtc": overrides.get("created_time_utc", "2026-09-10T04:00:00Z"),
                "status": overrides.get("status", "New"),
            },
        }

    def test_normalizes_id(self):
        alert = self.integration._normalize(self._mock_incident())
        assert alert.id == "sentinel-001"

    def test_normalizes_title(self):
        alert = self.integration._normalize(self._mock_incident())
        assert alert.title == "Suspicious sign-in"

    def test_maps_high_severity(self):
        alert = self.integration._normalize(self._mock_incident(severity="High"))
        assert alert.severity == "HIGH"

    def test_maps_medium_severity(self):
        alert = self.integration._normalize(self._mock_incident(severity="Medium"))
        assert alert.severity == "MEDIUM"

    def test_maps_low_severity(self):
        alert = self.integration._normalize(self._mock_incident(severity="Low"))
        assert alert.severity == "LOW"

    def test_maps_informational_severity(self):
        alert = self.integration._normalize(self._mock_incident(severity="Informational"))
        assert alert.severity == "INFORMATIONAL"

    def test_source_is_sentinel(self):
        alert = self.integration._normalize(self._mock_incident())
        assert alert.source == "Microsoft Sentinel"

    def test_timestamp_preserved(self):
        alert = self.integration._normalize(self._mock_incident())
        assert "2026-09-10" in alert.timestamp



# ── Wazuh indexer queries (the server API on :55000 has no /alerts) ───────
class _Resp:
    def __init__(self, status, payload):
        self.status_code, self._p = status, payload
    def json(self):
        return self._p
    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class TestWazuhIndexer:
    def _integ(self):
        from solsoc.integrations.wazuh import WazuhIntegration
        return WazuhIntegration(url="https://idx:9200/", username="u", password="p", verify_ssl=False, min_level=5)

    def test_fetch_queries_alert_indices_with_filters(self, monkeypatch):
        calls = []
        def fake(method, url, **kw):
            calls.append((method, url, kw))
            return _Resp(200, {"hits": {"hits": [{"_id": "h1", "_source": {
                "timestamp": "2026-09-23T08:00:00Z", "agent": {"name": "web-01"},
                "rule": {"level": 10, "description": "Brute force"}, "full_log": "x"}}]}})
        monkeypatch.setattr("solsoc.integrations.wazuh.requests.request", fake)
        alerts = self._integ().fetch_alerts(limit=25, since="2026-09-23T07:00:00Z")
        method, url, kw = calls[0]
        assert method == "POST" and url == "https://idx:9200/wazuh-alerts-*/_search"
        body = kw["json"]
        assert body["size"] == 25
        assert {"range": {"rule.level": {"gte": 5}}} in body["query"]["bool"]["filter"]
        assert {"range": {"timestamp": {"gt": "2026-09-23T07:00:00Z"}}} in body["query"]["bool"]["filter"]
        # After a cursor: oldest first, so a burst larger than `limit` is drained, not skipped
        assert body["sort"] == [{"timestamp": {"order": "asc"}}]
        assert kw["verify"] is False and kw["auth"] == ("u", "p")
        a = alerts[0]
        assert (a.id, a.title, a.severity, a.source) == ("h1", "Brute force", "HIGH", "Wazuh")
        assert "web-01" in a.description

    def test_connection_reports_cluster_and_count(self, monkeypatch):
        def fake(method, url, **kw):
            if url.endswith("/_count"):
                return _Resp(200, {"count": 1234})
            return _Resp(200, {"cluster_name": "wazuh-cluster", "version": {"number": "7.10.2"}})
        monkeypatch.setattr("solsoc.integrations.wazuh.requests.request", fake)
        assert self._integ().test_connection() == {"cluster": "wazuh-cluster", "version": "7.10.2", "alerts": 1234}

    def test_clear_errors_for_bad_credentials_and_wrong_port(self, monkeypatch):
        import pytest
        monkeypatch.setattr("solsoc.integrations.wazuh.requests.request", lambda *a, **k: _Resp(401, {}))
        with pytest.raises(PermissionError):
            self._integ().test_connection()
        monkeypatch.setattr("solsoc.integrations.wazuh.requests.request", lambda *a, **k: _Resp(404, {}))
        with pytest.raises(LookupError, match="9200"):
            self._integ().fetch_alerts()


# ── Sentinel REST behavior ────────────────────────────────────────────────
class TestSentinelREST:
    SUB = "d0cfe6b2-9ac0-4464-9919-dccaee2e48c0"
    CID = "11111111-2222-3333-4444-555555555555"

    def _integ(self, **kw):
        from solsoc.integrations.sentinel import SentinelIntegration
        args = dict(subscription_id=self.SUB, resource_group="myRg", workspace_name="myWorkspace",
                    tenant_id="contoso.onmicrosoft.com", client_id=self.CID, client_secret="s3cret",
                    allow_default_credential=False)
        args.update(kw)
        return SentinelIntegration(**args)

    def test_fetch_uses_token_then_lists_incidents_oldest_first_since(self, monkeypatch):
        calls = []
        def post(url, data=None, timeout=None):
            calls.append(("POST", url, data))
            return _Resp(200, {"access_token": "tok"})
        def get(url, params=None, headers=None, timeout=None, allow_redirects=None):
            calls.append(("GET", url, params, headers))
            return _Resp(200, {"value": [{"name": "abc", "properties": {
                "title": "Brute force", "severity": "High", "createdTimeUtc": "2026-09-23T09:00:00Z",
                "incidentNumber": 42, "additionalData": {"alertProductNames": ["Azure AD Identity Protection"], "tactics": ["CredentialAccess"]}}}]})
        monkeypatch.setattr("solsoc.integrations.sentinel.requests.post", post)
        monkeypatch.setattr("solsoc.integrations.sentinel.requests.get", get)
        alerts = self._integ().fetch_alerts(limit=25, since="2026-09-23T08:00:00Z")

        _, token_url, token_data = calls[0]
        assert token_url == "https://login.microsoftonline.com/contoso.onmicrosoft.com/oauth2/v2.0/token"
        assert token_data["scope"] == "https://management.azure.com/.default" and token_data["grant_type"] == "client_credentials"
        _, url, params, headers = calls[1]
        assert url.endswith(f"/subscriptions/{self.SUB}/resourceGroups/myRg/providers/Microsoft.OperationalInsights"
                            "/workspaces/myWorkspace/providers/Microsoft.SecurityInsights/incidents")
        assert params["$orderby"] == "properties/createdTimeUtc asc" and params["$top"] == 25
        assert params["$filter"] == "properties/createdTimeUtc gt 2026-09-23T08:00:00Z"
        assert headers["Authorization"] == "Bearer tok"
        a = alerts[0]
        assert (a.id, a.title, a.severity, a.source, a.timestamp) == ("abc", "Brute force (#42)", "HIGH", "Microsoft Sentinel", "2026-09-23T09:00:00Z")
        assert "CredentialAccess" in a.description

    def test_platform_mode_never_uses_the_servers_own_azure_identity(self):
        import pytest
        with pytest.raises(PermissionError, match="required"):
            self._integ(client_secret=None)._token()

    def test_rejects_malformed_ids_before_any_request(self):
        import pytest
        with pytest.raises(ValueError):
            self._integ(subscription_id="../../other").validate()
        with pytest.raises(ValueError):
            self._integ(workspace_name="bad/name").validate()

    def test_forbidden_explains_required_role(self, monkeypatch):
        import pytest
        monkeypatch.setattr("solsoc.integrations.sentinel.requests.post", lambda *a, **k: _Resp(200, {"access_token": "t"}))
        monkeypatch.setattr("solsoc.integrations.sentinel.requests.get", lambda *a, **k: _Resp(403, {}))
        with pytest.raises(PermissionError, match="Sentinel Reader"):
            self._integ().fetch_alerts()


# ── Splunk oneshot behavior ───────────────────────────────────────────────
class TestSplunkOneshot:
    def _integ(self, **kw):
        from solsoc.integrations.splunk import SplunkIntegration
        args = dict(url="https://splunk:8089/", username="u", password="p", verify_ssl=False)
        args.update(kw)
        return SplunkIntegration(**args)

    def test_oneshot_search_since_last_sync_oldest_first(self, monkeypatch):
        calls = []
        def req(method, url, **kw):
            calls.append((method, url, kw))
            return _Resp(200, {"results": [{"event_id": "e1", "rule_name": "Excessive failed logins", "urgency": "high",
                                            "_time": "2026-09-23T09:00:00.000+00:00", "src": "10.0.0.5"}]})
        monkeypatch.setattr("solsoc.integrations.splunk.requests.request", req)
        alerts = self._integ().fetch_alerts(limit=20, since="2026-09-23T08:00:00Z")
        method, url, kw = calls[0]
        assert method == "POST" and url == "https://splunk:8089/services/search/jobs"
        d = kw["data"]
        assert d["exec_mode"] == "oneshot" and d["output_mode"] == "json" and d["count"] == 20
        assert d["search"] == "search index=notable | sort 0 + _time | head 20"
        assert d["earliest_time"] == "1790150400.001"          # strictly after the last sync
        assert kw["auth"] == ("u", "p") and kw["verify"] is False
        assert (alerts[0].id, alerts[0].title, alerts[0].severity) == ("e1", "Excessive failed logins", "HIGH")

    def test_first_pull_looks_back_24h_and_custom_query_gets_search_prefix(self, monkeypatch):
        seen = {}
        def req(method, url, **kw):
            seen.update(kw["data"])
            return _Resp(200, {"results": []})
        monkeypatch.setattr("solsoc.integrations.splunk.requests.request", req)
        self._integ(query="index=security sourcetype=alerts").fetch_alerts(limit=5)
        assert seen["earliest_time"] == "-24h"
        assert "| sort 0 - _time |" in seen["search"]          # first pull: newest first
        assert seen["search"].startswith("search index=security sourcetype=alerts |")

    def test_token_auth_when_username_empty(self, monkeypatch):
        seen = {}
        def req(method, url, **kw):
            seen.update(kw)
            return _Resp(200, {"entry": [{"content": {"serverName": "sh1", "version": "9.3.1"}}]})
        monkeypatch.setattr("solsoc.integrations.splunk.requests.request", req)
        info = self._integ(username="", password="tok123").test_connection()
        assert seen["headers"]["Authorization"] == "Bearer tok123" and "auth" not in seen
        assert info["cluster"] == "sh1" and info["version"] == "9.3.1"

    def test_search_errors_are_reported_not_silenced(self, monkeypatch):
        import pytest
        class R(_Resp):
            reason = "Bad Request"
        monkeypatch.setattr("solsoc.integrations.splunk.requests.request",
                            lambda *a, **k: R(400, {"messages": [{"type": "FATAL", "text": "Unknown search command 'serch'"}]}))
        with pytest.raises(RuntimeError, match="Unknown search command"):
            self._integ(query="serch index=x").fetch_alerts()


class TestFirstPullOrder:
    """Without a cursor every connector still returns the newest alerts first."""

    def test_wazuh_first_pull_newest_first(self, monkeypatch):
        from solsoc.integrations.wazuh import WazuhIntegration
        seen = {}
        def fake(method, url, **kw):
            seen.update(kw["json"]); return _Resp(200, {"hits": {"hits": []}})
        monkeypatch.setattr("solsoc.integrations.wazuh.requests.request", fake)
        WazuhIntegration(url="https://idx:9200", username="u", password="p").fetch_alerts(limit=5)
        assert seen["sort"] == [{"timestamp": {"order": "desc"}}]

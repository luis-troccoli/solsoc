from __future__ import annotations

import uuid

import requests
import urllib3

from solsoc.integrations.base import SIEMIntegration
from solsoc.parsers.json_parser import _wazuh_level_to_severity
from solsoc.triage.models import Alert

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def _level_to_severity(level) -> str:
    return _wazuh_level_to_severity(level) or "MEDIUM"


class WazuhIntegration(SIEMIntegration):
    """
    Pulls alerts from the Wazuh INDEXER (OpenSearch), where Wazuh 4.x stores them
    in the wazuh-alerts-* indices. The Wazuh server API (port 55000) does not
    expose alerts.

    Credentials (env vars or constructor args):
        WAZUH_URL        — indexer URL, e.g. https://wazuh.example.com:9200
        WAZUH_USER       — indexer user (e.g. admin, or a read-only user)
        WAZUH_PASSWORD   — indexer password
        WAZUH_VERIFY_SSL — "false" to skip TLS verification (self-signed certs)
    """

    name = "wazuh"

    def __init__(
        self,
        url: str,
        username: str,
        password: str,
        verify_ssl: bool = True,
        index_pattern: str = "wazuh-alerts-*",
        min_level: int = 3,
        timeout: int = 30,
    ) -> None:
        self.url = url.rstrip("/")
        self.username = username
        self.password = password
        self.verify_ssl = verify_ssl
        self.index_pattern = index_pattern
        self.min_level = min_level
        self.timeout = timeout

    # ── public API ────────────────────────────────────────────────────────
    def test_connection(self) -> dict:
        """Check credentials and that alert indices exist. Returns {'cluster', 'alerts'}."""
        info = self._request("GET", "/")
        count = self._request("GET", f"/{self.index_pattern}/_count")
        return {
            "cluster": (info.get("cluster_name") or "unknown"),
            "version": (info.get("version") or {}).get("number"),
            "alerts": int(count.get("count", 0)),
        }

    def fetch_alerts(self, limit: int = 50, since: str | None = None) -> list[Alert]:
        """
        Level >= min_level. Without `since`: the newest alerts. With `since`: the OLDEST
        alerts after it, so a burst larger than `limit` is drained over several pulls
        instead of the older part being skipped when the cursor jumps to the newest.
        """
        filters: list[dict] = [{"range": {"rule.level": {"gte": self.min_level}}}]
        if since:
            filters.append({"range": {"timestamp": {"gt": since}}})
        body = {
            "size": max(1, min(int(limit), 500)),
            "sort": [{"timestamp": {"order": "asc" if since else "desc"}}],
            "query": {"bool": {"filter": filters}},
        }
        data = self._request("POST", f"/{self.index_pattern}/_search", json=body)
        hits = (data.get("hits") or {}).get("hits") or []
        return [self._normalize(h) for h in hits if isinstance(h, dict)]

    # ── internals ─────────────────────────────────────────────────────────
    def _request(self, method: str, path: str, **kw) -> dict:
        resp = requests.request(
            method,
            f"{self.url}{path}",
            auth=(self.username, self.password),
            verify=self.verify_ssl,
            timeout=self.timeout,
            allow_redirects=False,
            **kw,
        )
        if resp.status_code == 401:
            raise PermissionError("Wazuh indexer rejected the credentials (401).")
        if resp.status_code == 404:
            raise LookupError(f"Not found on the Wazuh indexer: {path} (404). Is this the indexer URL (usually port 9200)?")
        resp.raise_for_status()
        return resp.json()

    def _normalize(self, hit: dict) -> Alert:
        item = hit.get("_source", hit) or {}
        rule = item.get("rule") or {}
        agent = item.get("agent") or {}
        title = rule.get("description") or (f"Wazuh rule {rule.get('id')}" if rule.get("id") else "Wazuh Alert")
        description = item.get("full_log") or item.get("message")
        if agent.get("name"):
            description = f"[agent: {agent['name']}] {description or ''}".strip()
        return Alert(
            id=str(hit.get("_id") or item.get("id") or uuid.uuid4()),
            title=title,
            description=description,
            severity=_level_to_severity(rule.get("level")),
            source="Wazuh",
            timestamp=item.get("timestamp") or item.get("@timestamp"),
            raw=item,
        )

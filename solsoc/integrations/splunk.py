from __future__ import annotations

import uuid
from datetime import datetime

import requests
import urllib3

from solsoc.integrations.base import SIEMIntegration
from solsoc.triage.models import Alert

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

_SEV_MAP = {
    "critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW",
    "info": "INFORMATIONAL", "informational": "INFORMATIONAL",
}

# Splunk Enterprise Security notable events. Override for other setups.
DEFAULT_QUERY = "search index=notable"


def _to_epoch(ts: str) -> float | None:
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00")).timestamp()
    except ValueError:
        try:
            return float(ts)
        except (TypeError, ValueError):
            return None


class SplunkIntegration(SIEMIntegration):
    """
    Pulls alerts from the Splunk REST API with a oneshot search (results are
    returned directly — no job polling), newest first, optionally since a time.

    Auth: username + password, or leave username empty and pass an
    authentication token as the password (sent as a Bearer token).
    Management port is usually 8089.
    """

    name = "splunk"

    def __init__(
        self,
        url: str,
        username: str,
        password: str,
        query: str | None = None,
        verify_ssl: bool = True,
        timeout: int = 120,
    ) -> None:
        self.url = url.rstrip("/")
        self.username = username
        self.password = password
        self.query = (query or "").strip() or DEFAULT_QUERY
        self.verify_ssl = verify_ssl
        self.timeout = timeout

    def _auth_kwargs(self) -> dict:
        if self.username:
            return {"auth": (self.username, self.password)}
        return {"headers": {"Authorization": f"Bearer {self.password}"}}

    def _request(self, method: str, path: str, **kw) -> dict:
        resp = requests.request(
            method, f"{self.url}{path}", verify=self.verify_ssl, timeout=self.timeout,
            allow_redirects=False, **self._auth_kwargs(), **kw,
        )
        if resp.status_code == 401:
            raise PermissionError("Splunk rejected the credentials (401).")
        if resp.status_code == 404:
            raise LookupError(f"Not found on Splunk: {path} (404). Is this the management port (usually 8089)?")
        if resp.status_code >= 400:
            msgs = []
            try:
                msgs = [m.get("text", "") for m in resp.json().get("messages", [])]
            except ValueError:
                pass
            raise RuntimeError(f"Splunk error {resp.status_code}: {'; '.join(m for m in msgs if m) or resp.reason}")
        return resp.json()

    def _spl(self, limit: int, oldest_first: bool = False) -> str:
        q = self.query
        if not (q.startswith("search ") or q.startswith("|")):
            q = f"search {q}"
        return f"{q} | sort 0 {'+' if oldest_first else '-'} _time | head {int(limit)}"

    def test_connection(self) -> dict:
        info = self._request("GET", "/services/server/info", params={"output_mode": "json"})
        content = ((info.get("entry") or [{}])[0].get("content") or {})
        return {"cluster": content.get("serverName") or "splunk", "version": content.get("version"), "alerts": None}

    def fetch_alerts(self, limit: int = 50, since: str | None = None) -> list[Alert]:
        # Since a cursor: oldest first, so bursts larger than `limit` are drained, not skipped.
        limit = max(1, min(int(limit), 500))
        data = {"search": self._spl(limit, oldest_first=bool(since)), "exec_mode": "oneshot", "output_mode": "json", "count": limit}
        epoch = _to_epoch(since) if since else None
        data["earliest_time"] = f"{epoch + 0.001:.3f}" if epoch is not None else "-24h"
        result = self._request("POST", "/services/search/jobs", data=data)
        return [self._normalize(item) for item in result.get("results", [])]

    def _normalize(self, item: dict) -> Alert:
        alert_id = item.get("event_id") or item.get("_cd") or item.get("id") or str(uuid.uuid4())
        title = item.get("rule_name") or item.get("search_name") or item.get("title") or item.get("alert_name") or item.get("source") or "Splunk Alert"
        description = item.get("rule_description") or item.get("description") or item.get("message") or item.get("_raw")
        raw_sev = str(item.get("urgency") or item.get("severity") or item.get("risk_level") or "").lower()
        return Alert(
            id=str(alert_id),
            title=title,
            description=description,
            severity=_SEV_MAP.get(raw_sev, "MEDIUM"),
            source="Splunk",
            timestamp=item.get("_time") or item.get("timestamp"),
            raw=item,
        )

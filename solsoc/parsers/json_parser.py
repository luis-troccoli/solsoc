from __future__ import annotations

import json
import uuid

from solsoc.parsers.base import BaseParser
from solsoc.triage.models import Alert


class JSONParser(BaseParser):
    """
    Parses JSON alerts from multiple sources:
    - Generic JSON array of alert objects
    - Wazuh JSON alerts (single object or array)
    - Microsoft Sentinel JSON export
    """

    def parse(self, content: str) -> list[Alert]:
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            # Wazuh's native alerts.json is NDJSON: one JSON object per line
            data = [json.loads(line) for line in content.splitlines() if line.strip()]

        # Normalize to list
        if isinstance(data, dict):
            if "value" in data and isinstance(data["value"], list):
                items = data["value"]                      # Sentinel export
            elif isinstance(data.get("hits"), dict) and isinstance(data["hits"].get("hits"), list):
                items = data["hits"]["hits"]               # Wazuh indexer / OpenSearch export
            else:
                items = [data]
        elif isinstance(data, list):
            items = data
        else:
            raise ValueError("JSON content must be an object or array of alerts.")

        return [self._normalize(self._unwrap(item)) for item in items if isinstance(item, dict)]

    @staticmethod
    def _unwrap(item: dict) -> dict:
        """OpenSearch hits carry the alert in _source; keep _id as a fallback id."""
        if isinstance(item.get("_source"), dict):
            inner = dict(item["_source"])
            inner.setdefault("id", item.get("_id"))
            return inner
        return item

    def _normalize(self, item: dict) -> Alert:
        # Try to detect and map common SIEM field names
        alert_id = (
            str(item.get("id") or item.get("_id") or item.get("SystemAlertId") or uuid.uuid4())
        )

        rule = item.get("rule")
        manager = item.get("manager")
        is_wazuh = (
            isinstance(rule, dict) and "level" in rule
            and any(k in item for k in ("agent", "manager", "decoder"))
        )

        title = (
            item.get("title")
            or item.get("AlertDisplayName")
            or (rule.get("name") if isinstance(rule, dict) else None)
            or (rule.get("description") if isinstance(rule, dict) else None)   # Wazuh
            or item.get("name")
            or "Untitled Alert"
        )

        description = (
            item.get("description")
            or item.get("Description")
            or item.get("full_log")
        )

        severity = (
            item.get("severity")
            or item.get("Severity")
            or item.get("level")
            or (_wazuh_level_to_severity(rule.get("level")) if is_wazuh else None)
        )

        # Detect source SIEM
        # manager.name is the Wazuh server's hostname, not the SIEM — don't use it as source
        source = item.get("source") if isinstance(item.get("source"), str) else None
        if not source:
            if "SystemAlertId" in item or "WorkspaceSubscriptionId" in item:
                source = "Microsoft Sentinel"
            elif is_wazuh:
                source = "Wazuh"

        timestamp = (
            item.get("timestamp")
            or item.get("TimeGenerated")
            or item.get("StartTimeUtc")
        )

        return Alert(
            id=alert_id,
            title=str(title),
            description=str(description) if description else None,
            severity=str(severity) if severity else None,
            source=str(source) if source else None,
            timestamp=str(timestamp) if timestamp else None,
            raw=item,
        )


def _wazuh_level_to_severity(level) -> str | None:
    """Wazuh rule level (0-15) -> severity. Shared by the file parser and the live connector."""
    try:
        lvl = int(level)
    except (TypeError, ValueError):
        return None
    if lvl >= 13:
        return "CRITICAL"
    if lvl >= 10:
        return "HIGH"
    if lvl >= 7:
        return "MEDIUM"
    if lvl >= 4:
        return "LOW"
    return "INFORMATIONAL"

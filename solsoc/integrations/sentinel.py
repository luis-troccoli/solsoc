from __future__ import annotations

import re
import uuid
from urllib.parse import quote

import requests

from solsoc.integrations.base import SIEMIntegration
from solsoc.triage.models import Alert

_SEV_MAP = {"high": "HIGH", "medium": "MEDIUM", "low": "LOW", "informational": "INFORMATIONAL"}

API_VERSION = "2024-03-01"
_ARM = "https://management.azure.com"
_LOGIN = "https://login.microsoftonline.com"
_GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_TENANT = re.compile(r"^([0-9a-fA-F-]{36}|[A-Za-z0-9.-]{3,253})$")
_RG = re.compile(r"^[-\w._()]{1,90}$")
_WS = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{2,61}[A-Za-z0-9]$")


class SentinelIntegration(SIEMIntegration):
    """
    Pulls incidents from Microsoft Sentinel via the Azure REST API
    (Microsoft.SecurityInsights/incidents), newest first, optionally since a time.

    Auth: service principal (tenant_id, client_id, client_secret) with the
    "Microsoft Sentinel Reader" role on the workspace. For local CLI use only,
    allow_default_credential=True falls back to the az CLI / environment identity.
    """

    name = "sentinel"

    def __init__(
        self,
        subscription_id: str,
        resource_group: str,
        workspace_name: str,
        tenant_id: str | None = None,
        client_id: str | None = None,
        client_secret: str | None = None,
        allow_default_credential: bool = True,
        timeout: int = 30,
    ) -> None:
        self.subscription_id = subscription_id
        self.resource_group = resource_group
        self.workspace_name = workspace_name
        self._tenant_id = tenant_id
        self._client_id = client_id
        self._client_secret = client_secret
        self.allow_default_credential = allow_default_credential
        self.timeout = timeout

    # ── validation & auth ────────────────────────────────────────────────
    def validate(self) -> None:
        if not _GUID.match(self.subscription_id or ""):
            raise ValueError("Subscription ID must be a GUID")
        if not _RG.match(self.resource_group or ""):
            raise ValueError("Invalid resource group name")
        if not _WS.match(self.workspace_name or ""):
            raise ValueError("Invalid workspace name")
        if self._tenant_id and not _TENANT.match(self._tenant_id):
            raise ValueError("Invalid tenant ID")
        if self._client_id and not _GUID.match(self._client_id):
            raise ValueError("Client ID must be a GUID")

    def _token(self) -> str:
        if self._tenant_id and self._client_id and self._client_secret:
            resp = requests.post(
                f"{_LOGIN}/{quote(self._tenant_id)}/oauth2/v2.0/token",
                data={"grant_type": "client_credentials", "client_id": self._client_id,
                      "client_secret": self._client_secret, "scope": f"{_ARM}/.default"},
                timeout=self.timeout,
            )
            if resp.status_code in (400, 401):
                detail = ""
                try:
                    detail = resp.json().get("error_description", "").split("\r\n")[0]
                except ValueError:
                    pass
                raise PermissionError(f"Azure rejected the service principal credentials. {detail}".strip())
            resp.raise_for_status()
            return resp.json()["access_token"]
        if not self.allow_default_credential:
            raise PermissionError("Tenant ID, client ID and client secret are required.")
        from azure.identity import DefaultAzureCredential  # local CLI use only
        return DefaultAzureCredential().get_token(f"{_ARM}/.default").token

    def _incidents_url(self) -> str:
        return (f"{_ARM}/subscriptions/{quote(self.subscription_id)}/resourceGroups/{quote(self.resource_group)}"
                f"/providers/Microsoft.OperationalInsights/workspaces/{quote(self.workspace_name)}"
                f"/providers/Microsoft.SecurityInsights/incidents")

    def _list(self, params: dict) -> list[dict]:
        self.validate()
        resp = requests.get(
            self._incidents_url(),
            params={"api-version": API_VERSION, **params},
            headers={"Authorization": f"Bearer {self._token()}"},
            timeout=self.timeout,
            allow_redirects=False,
        )
        if resp.status_code == 403:
            raise PermissionError("Access denied. Grant the service principal the 'Microsoft Sentinel Reader' role on the workspace.")
        if resp.status_code == 404:
            raise LookupError("Workspace not found. Check the subscription ID, resource group and workspace name.")
        resp.raise_for_status()
        return resp.json().get("value", [])

    # ── public API ───────────────────────────────────────────────────────
    def test_connection(self) -> dict:
        latest = self._list({"$orderby": "properties/createdTimeUtc desc", "$top": 1})
        return {"cluster": self.workspace_name, "version": API_VERSION,
                "alerts": None, "latest": (latest[0].get("properties") or {}).get("createdTimeUtc") if latest else None}

    def fetch_alerts(self, limit: int = 50, since: str | None = None) -> list[Alert]:
        # Since a cursor: oldest first, so bursts larger than `limit` are drained, not skipped.
        order = "asc" if since else "desc"
        params = {"$orderby": f"properties/createdTimeUtc {order}", "$top": max(1, min(int(limit), 500))}
        if since:
            params["$filter"] = f"properties/createdTimeUtc gt {since}"
        return [self._normalize(i) for i in self._list(params)]

    def _normalize(self, incident: dict) -> Alert:
        props = incident.get("properties") or {}
        extra = props.get("additionalData") or {}
        products = ", ".join(extra.get("alertProductNames") or [])
        tactics = ", ".join(extra.get("tactics") or [])
        desc_parts = [props.get("description")]
        if products:
            desc_parts.append(f"Products: {products}")
        if tactics:
            desc_parts.append(f"Tactics: {tactics}")
        title = props.get("title") or "Sentinel Incident"
        if props.get("incidentNumber"):
            title = f"{title} (#{props['incidentNumber']})"
        return Alert(
            id=str(incident.get("name") or uuid.uuid4()),
            title=title,
            description=" · ".join(p for p in desc_parts if p) or None,
            severity=_SEV_MAP.get(str(props.get("severity", "")).lower(), "MEDIUM"),
            source="Microsoft Sentinel",
            timestamp=props.get("createdTimeUtc"),
            raw=incident,
        )

from __future__ import annotations

import os
import re
import socket
from functools import lru_cache

import requests

_VT_KEY = None
_ABUSE_KEY = None


def _load_keys() -> None:
    global _VT_KEY, _ABUSE_KEY
    _VT_KEY = os.getenv("VIRUSTOTAL_API_KEY") or None
    _ABUSE_KEY = os.getenv("ABUSEIPDB_API_KEY") or None


def _is_ip(value: str) -> bool:
    try:
        socket.inet_aton(value)
        return True
    except OSError:
        return False


def _is_domain(value: str) -> bool:
    pattern = r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
    return bool(re.match(pattern, value))


def _is_hash(value: str) -> bool:
    return bool(re.match(r"^[a-fA-F0-9]{32,64}$", value))


def _extract_iocs(text: str) -> dict[str, list[str]]:
    """Extract IPs, domains, and hashes from alert text."""
    iocs: dict[str, list[str]] = {"ips": [], "domains": [], "hashes": []}
    if not text:
        return iocs

    tokens = re.findall(r"[\w.\-:/]+", text)
    for token in tokens:
        token = token.strip(":/.")
        if _is_ip(token) and not token.startswith(("10.", "192.168.", "172.")):
            if token not in iocs["ips"]:
                iocs["ips"].append(token)
        elif _is_hash(token) and token not in iocs["hashes"]:
            iocs["hashes"].append(token)
        elif _is_domain(token) and token not in iocs["domains"]:
            iocs["domains"].append(token)

    return iocs


@lru_cache(maxsize=256)
def _vt_lookup(ioc: str, ioc_type: str) -> str | None:
    """Query VirusTotal for an IP, domain, or file hash."""
    if not _VT_KEY:
        return None
    endpoints = {
        "ip": f"https://www.virustotal.com/api/v3/ip_addresses/{ioc}",
        "domain": f"https://www.virustotal.com/api/v3/domains/{ioc}",
        "hash": f"https://www.virustotal.com/api/v3/files/{ioc}",
    }
    url = endpoints.get(ioc_type)
    if not url:
        return None
    try:
        resp = requests.get(url, headers={"x-apikey": _VT_KEY}, timeout=10)
        if resp.status_code == 200:
            data = resp.json().get("data", {}).get("attributes", {})
            stats = data.get("last_analysis_stats", {})
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            total = sum(stats.values()) if stats else 0
            if total > 0:
                return f"VirusTotal: {malicious} malicious, {suspicious} suspicious out of {total} engines"
        elif resp.status_code == 404:
            return "VirusTotal: not found in database"
    except Exception:
        pass
    return None


@lru_cache(maxsize=256)
def _abuseipdb_lookup(ip: str) -> str | None:
    """Query AbuseIPDB for an IP address."""
    if not _ABUSE_KEY:
        return None
    try:
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": _ABUSE_KEY, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 30},
            timeout=10,
        )
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            score = data.get("abuseConfidenceScore", 0)
            reports = data.get("totalReports", 0)
            country = data.get("countryCode", "")
            if reports > 0:
                return f"AbuseIPDB: {score}% confidence, {reports} reports in last 30 days (country: {country})"
            return f"AbuseIPDB: no reports, confidence score {score}%"
    except Exception:
        pass
    return None


def enrich_alert_text(text: str) -> str | None:
    """
    Extract IOCs from alert text and query available TI sources.
    Returns an enrichment summary string, or None if nothing was found
    or no API keys are configured.
    """
    _load_keys()

    if not _VT_KEY and not _ABUSE_KEY:
        return None

    if not text:
        return None

    iocs = _extract_iocs(text)
    findings: list[str] = []

    for ip in iocs["ips"][:3]:  # limit to 3 IPs to avoid rate limits
        if _ABUSE_KEY:
            result = _abuseipdb_lookup(ip)
            if result:
                findings.append(f"{ip} — {result}")
        if _VT_KEY:
            result = _vt_lookup(ip, "ip")
            if result:
                findings.append(f"{ip} — {result}")

    for domain in iocs["domains"][:2]:
        if _VT_KEY:
            result = _vt_lookup(domain, "domain")
            if result:
                findings.append(f"{domain} — {result}")

    for h in iocs["hashes"][:2]:
        if _VT_KEY:
            result = _vt_lookup(h, "hash")
            if result:
                findings.append(f"{h} — {result}")

    return "\n".join(findings) if findings else None

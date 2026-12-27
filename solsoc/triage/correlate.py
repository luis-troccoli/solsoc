from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime

from solsoc.triage.models import Alert, TriageResult


@dataclass
class CorrelatedIncident:
    """A group of alerts correlated as a single incident."""
    incident_id: int
    alerts: list[Alert] = field(default_factory=list)
    results: list[TriageResult] = field(default_factory=list)
    host: str | None = None
    user: str | None = None
    mitre_techniques: list[str] = field(default_factory=list)
    window_start: datetime | None = None
    window_end: datetime | None = None
    assessment: str | None = None        # LLM combined analysis
    recommended_action: str | None = None
    severity: str = "MEDIUM"


def _parse_timestamp(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None


def _extract_host(alert: Alert) -> str | None:
    """Extract hostname from alert fields."""
    if alert.raw:
        for key in ("hostname", "host", "agent.name", "computer", "device", "src_host", "dest_host"):
            val = alert.raw.get(key)
            if val and isinstance(val, str):
                return val.lower()
    # Try to extract from title/description
    text = f"{alert.title or ''} {alert.description or ''}"
    match = re.search(r"\b([a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z]{2,})\b", text)
    if match:
        return match.group(1).lower()
    return None


def _extract_user(alert: Alert) -> str | None:
    """Extract username from alert fields."""
    if alert.raw:
        for key in ("user", "username", "user.name", "account", "actor", "src_user"):
            val = alert.raw.get(key)
            if val and isinstance(val, str) and val not in ("system", "SYSTEM", "-"):
                return val.lower()
    text = f"{alert.title or ''} {alert.description or ''}"
    match = re.search(r"\b(?:user|account|actor)\s+([a-zA-Z0-9._@-]+)", text, re.IGNORECASE)
    if match:
        return match.group(1).lower()
    return None


def _mitre_family(technique: str | None) -> str | None:
    """Extract the top-level MITRE technique ID (e.g. T1110 from T1110.001)."""
    if not technique:
        return None
    match = re.match(r"(T\d{4})", technique)
    return match.group(1) if match else None


def correlate_alerts(
    alerts: list[Alert],
    results: list[TriageResult],
    window_minutes: int = 15,
) -> tuple[list[CorrelatedIncident], list[TriageResult]]:
    """
    Group alerts and their triage results into correlated incidents.

    Alerts are grouped when they share:
    - Same host OR same user, AND
    - Timestamps within window_minutes of each other

    Returns:
        (incidents, uncorrelated) — incidents with 2+ alerts, and solo results
    """
    # Pair alerts with their results
    result_by_id = {r.alert_id: r for r in results}
    pairs = [(a, result_by_id.get(a.id)) for a in alerts if a.id in result_by_id]

    # Extract metadata
    enriched = []
    for alert, result in pairs:
        enriched.append({
            "alert": alert,
            "result": result,
            "host": _extract_host(alert),
            "user": _extract_user(alert),
            "ts": _parse_timestamp(alert.timestamp),
            "mitre_family": _mitre_family(result.mitre_technique) if result else None,
        })

    # Group by host or user within time window
    used: set[int] = set()
    incidents: list[CorrelatedIncident] = []
    incident_counter = 1

    for i, item in enumerate(enriched):
        if i in used:
            continue

        group = [i]
        used.add(i)

        for j, other in enumerate(enriched):
            if j in used or j == i:
                continue

            # Must share host or user
            same_host = item["host"] and other["host"] and item["host"] == other["host"]
            same_user = item["user"] and other["user"] and item["user"] == other["user"]
            if not (same_host or same_user):
                continue

            # Must be within time window (if both have timestamps)
            if item["ts"] and other["ts"]:
                delta = abs((item["ts"] - other["ts"]).total_seconds())
                if delta > window_minutes * 60:
                    continue

            group.append(j)
            used.add(j)

        if len(group) < 2:
            continue  # not enough to form an incident

        incident_alerts = [enriched[k]["alert"] for k in group]
        incident_results = [enriched[k]["result"] for k in group]
        timestamps = [enriched[k]["ts"] for k in group if enriched[k]["ts"]]
        mitre_techniques = list({
            enriched[k]["result"].mitre_technique
            for k in group
            if enriched[k]["result"] and enriched[k]["result"].mitre_technique
        })

        # Determine incident severity — highest among correlated results
        sev_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"]
        severities = [enriched[k]["result"].severity for k in group if enriched[k]["result"]]
        incident_severity = next(
            (s for s in sev_order if s in severities),
            "MEDIUM"
        )

        incident = CorrelatedIncident(
            incident_id=incident_counter,
            alerts=incident_alerts,
            results=incident_results,
            host=enriched[group[0]]["host"],
            user=enriched[group[0]]["user"],
            mitre_techniques=mitre_techniques,
            window_start=min(timestamps) if timestamps else None,
            window_end=max(timestamps) if timestamps else None,
            severity=incident_severity,
        )
        incidents.append(incident)
        incident_counter += 1

    # Uncorrelated — alerts not in any incident
    correlated_ids = {a.id for inc in incidents for a in inc.alerts}
    uncorrelated = [r for r in results if r.alert_id not in correlated_ids]

    return incidents, uncorrelated


def build_incident_prompt(incident: CorrelatedIncident) -> str:
    """Build a prompt for the LLM to analyze a correlated incident."""
    lines = [
        f"You are analyzing a correlated security incident consisting of {len(incident.alerts)} related alerts.",
        "",
    ]
    if incident.host:
        lines.append(f"Affected host: {incident.host}")
    if incident.user:
        lines.append(f"Affected user: {incident.user}")
    if incident.window_start and incident.window_end:
        lines.append(
            f"Time window: {incident.window_start.strftime('%H:%M:%S')} → "
            f"{incident.window_end.strftime('%H:%M:%S')} UTC"
        )
    if incident.mitre_techniques:
        lines.append(f"MITRE techniques observed: {', '.join(incident.mitre_techniques)}")

    lines += ["", "Individual alert verdicts:", ""]
    for i, (alert, result) in enumerate(zip(incident.alerts, incident.results), 1):
        lines.append(f"Alert {i}: {alert.title}")
        lines.append(f"  Verdict: {result.verdict} | Severity: {result.severity} | Confidence: {result.confidence_score}%")
        lines.append(f"  Reason: {result.reason}")
        if result.mitre_technique:
            lines.append(f"  MITRE: {result.mitre_technique}")
        lines.append("")

    lines += [
        "Based on these correlated alerts, provide a combined incident assessment.",
        "Respond ONLY with a JSON object:",
        "{",
        '  "assessment": "<2-3 sentence analysis of what is happening — treat these as one incident, not individual alerts>",',
        '  "recommended_action": "<single most important action the analyst should take right now>",',
        '  "severity": "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"',
        "}",
    ]
    return "\n".join(lines)


def enrich_incidents_with_llm(
    incidents: list[CorrelatedIncident],
    provider,
) -> list[CorrelatedIncident]:
    """
    For each incident, call the LLM to generate a combined assessment.
    Updates incident.assessment and incident.recommended_action in place.
    """
    import re

    from solsoc.triage.prompt import SYSTEM_PROMPT

    for incident in incidents:
        prompt = build_incident_prompt(incident)
        try:
            if provider.name == "anthropic":
                message = provider.client.messages.create(
                    model=provider.model,
                    max_tokens=500,
                    system=SYSTEM_PROMPT,
                    messages=[{"role": "user", "content": prompt}],
                )
                raw = message.content[0].text
            elif provider.name == "openai":
                response = provider.client.chat.completions.create(
                    model=provider.model,
                    max_tokens=500,
                    messages=[
                        {"role": "system", "content": SYSTEM_PROMPT},
                        {"role": "user", "content": prompt},
                    ],
                )
                raw = response.choices[0].message.content or ""
            elif provider.name == "gemini":
                import google.generativeai as genai
                model = genai.GenerativeModel(
                    model_name=provider.model,
                    system_instruction=SYSTEM_PROMPT,
                )
                raw = model.generate_content(prompt).text or ""
            else:
                continue

            cleaned = re.sub(r"```(?:json)?|```", "", raw).strip()
            data = json.loads(cleaned)
            incident.assessment = data.get("assessment")
            incident.recommended_action = data.get("recommended_action")
            if data.get("severity") in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"):
                incident.severity = data["severity"]

        except Exception:
            pass  # Never let correlation LLM calls break triage

    return incidents

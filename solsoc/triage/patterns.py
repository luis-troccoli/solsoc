from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path


@dataclass
class AttackPattern:
    """A detected multi-session attack pattern."""
    pattern_id: int
    hosts: list[str] = field(default_factory=list)
    users: list[str] = field(default_factory=list)
    mitre_chain: list[str] = field(default_factory=list)
    alert_titles: list[str] = field(default_factory=list)
    sessions: list[int] = field(default_factory=list)
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    alert_count: int = 0
    severity: str = "HIGH"
    assessment: str | None = None
    recommended_action: str | None = None


# MITRE technique families that suggest progression stages
_INITIAL_ACCESS = {"T1190", "T1133", "T1078", "T1566", "T1189", "T1091"}
_EXECUTION = {"T1059", "T1053", "T1047", "T1569", "T1204"}
_PERSISTENCE = {"T1547", "T1053", "T1078", "T1136", "T1505"}
_PRIVILEGE_ESCALATION = {"T1548", "T1134", "T1068", "T1055"}
_LATERAL_MOVEMENT = {"T1021", "T1550", "T1534", "T1570"}
_EXFILTRATION = {"T1041", "T1048", "T1567", "T1011"}
_IMPACT = {"T1486", "T1490", "T1561", "T1499", "T1485"}

_STAGE_MAP = {
    "Initial Access": _INITIAL_ACCESS,
    "Execution": _EXECUTION,
    "Persistence": _PERSISTENCE,
    "Privilege Escalation": _PRIVILEGE_ESCALATION,
    "Lateral Movement": _LATERAL_MOVEMENT,
    "Exfiltration": _EXFILTRATION,
    "Impact": _IMPACT,
}


def _technique_id(technique: str | None) -> str | None:
    if not technique:
        return None
    match = re.match(r"(T\d{4})", technique)
    return match.group(1) if match else None


def _get_stage(technique_id: str | None) -> str | None:
    if not technique_id:
        return None
    for stage, ids in _STAGE_MAP.items():
        if technique_id in ids:
            return stage
    return None


def _load_tp_results(
    db_path: Path,
    days: int | None = None,
) -> list[dict]:
    """Load TRUE_POSITIVE results from SQLite with session metadata."""
    if not db_path.exists():
        return []
    try:
        con = sqlite3.connect(str(db_path))
        con.row_factory = sqlite3.Row
        where = ""
        params: list = []
        if days:
            cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
            where = "WHERE s.run_at >= ?"
            params.append(cutoff)
        rows = con.execute(
            f"""
            SELECT r.session_id, r.alert_title, r.mitre_technique,
                   r.severity, r.reason, s.run_at, s.siem
            FROM triage_results r
            JOIN triage_sessions s ON r.session_id = s.id
            {where}
            AND r.verdict = 'TRUE_POSITIVE'
            AND r.mitre_technique IS NOT NULL
            ORDER BY s.run_at ASC
            """,
            params,
        ).fetchall()
        con.close()
        return [dict(r) for r in rows]
    except Exception:
        return []


def detect_patterns(
    db_path: Path,
    days: int = 7,
    min_techniques: int = 2,
    min_sessions: int = 2,
) -> list[AttackPattern]:
    """
    Detect multi-stage attack patterns across triage sessions.

    Looks for sequences of MITRE techniques that suggest attack progression
    (e.g. Initial Access → Lateral Movement → Exfiltration).

    min_techniques: minimum number of distinct MITRE technique families
    min_sessions: minimum number of separate triage sessions
    """
    rows = _load_tp_results(db_path, days=days)
    if not rows:
        return []

    # Group by session
    sessions: dict[int, list[dict]] = {}
    for row in rows:
        sid = row["session_id"]
        if sid not in sessions:
            sessions[sid] = []
        sessions[sid].append(row)

    if len(sessions) < min_sessions:
        return []

    # Build technique timeline across all sessions
    technique_timeline: list[dict] = []
    for sid, results in sorted(sessions.items()):
        for r in results:
            tid = _technique_id(r["mitre_technique"])
            stage = _get_stage(tid)
            if tid:
                technique_timeline.append({
                    "session_id": sid,
                    "run_at": r["run_at"],
                    "technique_id": tid,
                    "technique_full": r["mitre_technique"],
                    "stage": stage,
                    "alert_title": r["alert_title"],
                    "severity": r["severity"],
                })

    if not technique_timeline:
        return []

    # Find progressions — look for technique chains across sessions
    # Group by overlapping stage sequences
    stages_seen: list[str] = []
    techniques_seen: list[str] = []
    sessions_involved: set[int] = set()
    alert_titles: list[str] = []
    pattern_counter = 1
    patterns: list[AttackPattern] = []

    for item in technique_timeline:
        if item["stage"] and item["stage"] not in stages_seen:
            stages_seen.append(item["stage"])
        if item["technique_full"] not in techniques_seen:
            techniques_seen.append(item["technique_full"])
        sessions_involved.add(item["session_id"])
        if item["alert_title"] not in alert_titles:
            alert_titles.append(item["alert_title"])

    # A meaningful pattern needs multiple stages and multiple sessions
    meaningful_stages = [s for s in stages_seen if s is not None]
    if len(meaningful_stages) >= min_techniques and len(sessions_involved) >= min_sessions:
        # Get time range
        timestamps = [
            datetime.fromisoformat(item["run_at"].replace("Z", "+00:00"))
            for item in technique_timeline
        ]
        severities = [item["severity"] for item in technique_timeline]
        sev_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"]
        top_severity = next((s for s in sev_order if s in severities), "MEDIUM")

        pattern = AttackPattern(
            pattern_id=pattern_counter,
            mitre_chain=techniques_seen,
            alert_titles=alert_titles,
            sessions=list(sessions_involved),
            first_seen=min(timestamps) if timestamps else None,
            last_seen=max(timestamps) if timestamps else None,
            alert_count=len(technique_timeline),
            severity=top_severity,
        )
        patterns.append(pattern)
        pattern_counter += 1

    return patterns


def build_pattern_prompt(pattern: AttackPattern) -> str:
    """Build a prompt for the LLM to analyze a multi-session attack pattern."""
    lines = [
        "You are analyzing a potential multi-stage attack pattern detected across multiple triage sessions.",
        "",
        f"Sessions involved: {len(pattern.sessions)}",
        f"Total alerts: {pattern.alert_count}",
    ]
    if pattern.first_seen and pattern.last_seen:
        duration = pattern.last_seen - pattern.first_seen
        hours = int(duration.total_seconds() // 3600)
        minutes = int((duration.total_seconds() % 3600) // 60)
        lines.append(
            f"Time span: {pattern.first_seen.strftime('%Y-%m-%d %H:%M')} → "
            f"{pattern.last_seen.strftime('%Y-%m-%d %H:%M')} UTC "
            f"({hours}h {minutes}m)"
        )

    lines += ["", "MITRE ATT&CK techniques observed (in order):"]
    for i, technique in enumerate(pattern.mitre_chain, 1):
        lines.append(f"  {i}. {technique}")

    lines += ["", "Alert titles (in order of detection):"]
    for title in pattern.alert_titles:
        lines.append(f"  - {title}")

    lines += [
        "",
        "Based on the technique chain and alert sequence, provide a threat assessment.",
        "Respond ONLY with a JSON object:",
        "{",
        '  "assessment": "<2-4 sentence narrative of the attack — what happened, in what order, and what the attacker was likely trying to achieve>",',
        '  "recommended_action": "<the single most important action the analyst should take right now>",',
        '  "severity": "CRITICAL" | "HIGH" | "MEDIUM" | "LOW",',
        '  "attack_name": "<short descriptive name for this pattern, e.g. Credential Theft and Lateral Movement>"',
        "}",
    ]
    return "\n".join(lines)


def enrich_patterns_with_llm(
    patterns: list[AttackPattern],
    provider,
) -> list[AttackPattern]:
    """Call the LLM to generate narrative assessments for each pattern."""
    import re

    from solsoc.triage.prompt import SYSTEM_PROMPT

    for pattern in patterns:
        prompt = build_pattern_prompt(pattern)
        try:
            if provider.name == "anthropic":
                message = provider.client.messages.create(
                    model=provider.model,
                    max_tokens=600,
                    system=SYSTEM_PROMPT,
                    messages=[{"role": "user", "content": prompt}],
                )
                raw = message.content[0].text
            elif provider.name == "openai":
                response = provider.client.chat.completions.create(
                    model=provider.model,
                    max_tokens=600,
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
            pattern.assessment = data.get("assessment")
            pattern.recommended_action = data.get("recommended_action")
            if data.get("severity") in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                pattern.severity = data["severity"]
            if data.get("attack_name"):
                pattern._attack_name = data["attack_name"]

        except Exception:
            pass

    return patterns

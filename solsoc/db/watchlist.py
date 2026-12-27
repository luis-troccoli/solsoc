from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from solsoc.db.store import get_db_path, init_db

# Points per severity
_SEVERITY_POINTS = {
    "CRITICAL": 100,
    "HIGH": 50,
    "MEDIUM": 20,
    "LOW": 5,
    "INFORMATIONAL": 1,
}

# Watchlist threshold — entities above this score are flagged
WATCHLIST_THRESHOLD = 100

# Decay half-life in days — score halves every 30 days
_DECAY_DAYS = 30


def _decayed_score(points: int, days_ago: float) -> float:
    """Apply exponential decay to a score based on age."""
    decay_factor = 0.5 ** (days_ago / _DECAY_DAYS)
    return points * decay_factor


def _init_watchlist_tables(db_path: Path) -> None:
    """Create watchlist tables if they don't exist."""
    init_db(db_path)
    with sqlite3.connect(str(db_path)) as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS entity_scores (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            entity_type TEXT    NOT NULL,  -- 'host' or 'user'
            entity_name TEXT    NOT NULL,
            points      INTEGER NOT NULL,
            severity    TEXT    NOT NULL,
            alert_title TEXT    NOT NULL,
            session_id  INTEGER,
            scored_at   TEXT    NOT NULL,
            UNIQUE(entity_name, alert_title, scored_at)
        );
        """)


def update_scores(
    results: list,
    alerts: list | None = None,
    session_id: int | None = None,
    db_path: Path | None = None,
) -> None:
    """
    Update entity threat scores based on triage results.
    Only TRUE_POSITIVE results contribute to scores.
    Pass alerts alongside results for better host/user extraction.
    """
    path = db_path or get_db_path()
    _init_watchlist_tables(path)

    now = datetime.now(timezone.utc).isoformat()

    # Build alert lookup by ID for raw data access
    alert_by_id: dict[str, object] = {}
    if alerts:
        for alert in alerts:
            alert_by_id[alert.id] = alert

    def _extract_host(result) -> str | None:
        alert = alert_by_id.get(result.alert_id)
        raw = getattr(alert, "raw", {}) or {}
        for key in ("hostname", "host", "agent.name", "computer", "device"):
            val = raw.get(key)
            if val and isinstance(val, str):
                return val.lower()
        return None

    def _extract_user(result) -> str | None:
        alert = alert_by_id.get(result.alert_id)
        raw = getattr(alert, "raw", {}) or {}
        for key in ("username", "user", "user.name", "account", "actor"):
            val = raw.get(key)
            if val and isinstance(val, str) and val not in ("system", "SYSTEM", "-"):
                return val.lower()
        return None

    with sqlite3.connect(str(path)) as con:
        for result in results:
            if result.verdict != "TRUE_POSITIVE":
                continue

            points = _SEVERITY_POINTS.get(result.severity, 5)

            host = _extract_host(result)
            if host:
                try:
                    con.execute(
                        "INSERT OR IGNORE INTO entity_scores "
                        "(entity_type, entity_name, points, severity, alert_title, session_id, scored_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)",
                        ("host", host, points, result.severity, result.alert_title, session_id, now),
                    )
                except Exception:
                    pass

            user = _extract_user(result)
            if user:
                try:
                    con.execute(
                        "INSERT OR IGNORE INTO entity_scores "
                        "(entity_type, entity_name, points, severity, alert_title, session_id, scored_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)",
                        ("user", user, points, result.severity, result.alert_title, session_id, now),
                    )
                except Exception:
                    pass
        con.commit()


def get_scores(
    db_path: Path | None = None,
    entity_type: str | None = None,
    days: int = 30,
    top: int | None = None,
) -> list[dict]:
    """
    Calculate current threat scores for all entities with decay applied.
    Returns list of {entity_type, entity_name, score, tp_count, last_seen} dicts.
    """
    path = db_path or get_db_path()
    _init_watchlist_tables(path)

    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    now = datetime.now(timezone.utc)

    with sqlite3.connect(str(path)) as con:
        con.row_factory = sqlite3.Row
        where = "WHERE scored_at >= ?"
        params: list = [cutoff]
        if entity_type:
            where += " AND entity_type = ?"
            params.append(entity_type)

        rows = con.execute(
            f"SELECT entity_type, entity_name, points, severity, scored_at "
            f"FROM entity_scores {where} "
            f"ORDER BY entity_name, scored_at DESC",
            params,
        ).fetchall()

    # Group and apply decay
    entities: dict[tuple, dict] = {}
    for row in rows:
        key = (row["entity_type"], row["entity_name"])
        scored_at = datetime.fromisoformat(row["scored_at"].replace("Z", "+00:00"))
        days_ago = (now - scored_at).total_seconds() / 86400
        decayed = _decayed_score(row["points"], days_ago)

        if key not in entities:
            entities[key] = {
                "entity_type": row["entity_type"],
                "entity_name": row["entity_name"],
                "score": 0.0,
                "tp_count": 0,
                "last_seen": scored_at,
            }
        entities[key]["score"] += decayed
        entities[key]["tp_count"] += 1
        entities[key]["last_seen"] = max(entities[key]["last_seen"], scored_at)

    # Round scores and sort
    result = []
    for data in entities.values():
        data["score"] = round(data["score"])
        data["on_watchlist"] = data["score"] >= WATCHLIST_THRESHOLD
        result.append(data)

    result.sort(key=lambda x: x["score"], reverse=True)

    if top:
        result = result[:top]

    return result


def get_entity_history(
    entity_name: str,
    db_path: Path | None = None,
    days: int = 30,
) -> list[dict]:
    """Get the full TP history for a specific host or user."""
    path = db_path or get_db_path()
    _init_watchlist_tables(path)

    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()

    with sqlite3.connect(str(path)) as con:
        con.row_factory = sqlite3.Row
        rows = con.execute(
            "SELECT entity_type, entity_name, points, severity, alert_title, scored_at "
            "FROM entity_scores "
            "WHERE entity_name = ? AND scored_at >= ? "
            "ORDER BY scored_at DESC",
            (entity_name.lower(), cutoff),
        ).fetchall()

    return [dict(r) for r in rows]


def get_watchlist_context(
    alerts: list,
    db_path: Path | None = None,
) -> str | None:
    """
    Check if any alerts involve watchlisted hosts/users.
    Returns a context string to inject into the LLM prompt, or None.
    """
    import re

    path = db_path or get_db_path()
    scores = get_scores(db_path=path)
    watchlisted = {
        s["entity_name"]: s
        for s in scores
        if s["on_watchlist"]
    }

    if not watchlisted:
        return None

    findings = []
    for alert in alerts:
        raw = getattr(alert, "raw", {}) or {}
        text = f"{alert.title or ''} {getattr(alert, 'description', '') or ''}"

        # Check raw fields
        candidates = []
        for key in ("hostname", "host", "agent.name", "username", "user", "user.name"):
            val = raw.get(key, "")
            if val and isinstance(val, str):
                candidates.append(val.lower())

        # Check text
        for word in re.findall(r"\b[\w.-]+\b", text):
            candidates.append(word.lower())

        for candidate in candidates:
            if candidate in watchlisted:
                s = watchlisted[candidate]
                finding = (
                    f"{s['entity_name']} is on the watchlist — "
                    f"threat score: {s['score']} "
                    f"({s['tp_count']} TRUE_POSITIVE(s) in the last 30 days)"
                )
                if finding not in findings:
                    findings.append(finding)

    return "\n".join(findings) if findings else None

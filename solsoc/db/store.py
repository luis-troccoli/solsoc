from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from solsoc.triage.models import TriageResult

# Default DB location: ~/.solsoc/solsoc.db
_DEFAULT_DB = Path.home() / ".solsoc" / "solsoc.db"


def get_db_path() -> Path:
    import os
    custom = os.getenv("SOLSOC_DB_PATH")
    return Path(custom) if custom else _DEFAULT_DB


@contextmanager
def _conn(db_path: Path | None = None):
    path = db_path or get_db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(path))
    con.row_factory = sqlite3.Row
    try:
        yield con
        con.commit()
    finally:
        con.close()


def init_db(db_path: Path | None = None) -> None:
    """Create tables if they don't exist."""
    with _conn(db_path) as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS triage_sessions (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            run_at      TEXT    NOT NULL,
            provider    TEXT    NOT NULL,
            siem        TEXT,
            total       INTEGER NOT NULL,
            tp          INTEGER NOT NULL,
            fp          INTEGER NOT NULL,
            review      INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS triage_results (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id      INTEGER NOT NULL REFERENCES triage_sessions(id),
            alert_id        TEXT    NOT NULL,
            alert_title     TEXT    NOT NULL,
            verdict         TEXT    NOT NULL,
            analyst_verdict TEXT,
            severity        TEXT    NOT NULL,
            confidence      INTEGER NOT NULL,
            mitre_technique TEXT,
            reason          TEXT    NOT NULL,
            reasoning       TEXT,
            provider        TEXT    NOT NULL,
            run_at          TEXT    NOT NULL
        );
        """)


def save_session(
    results: list[TriageResult],
    provider: str,
    siem: str | None = None,
    db_path: Path | None = None,
) -> int:
    """Save a full triage session. Returns the session ID."""
    init_db(db_path)
    run_at = datetime.now(timezone.utc).isoformat()
    tp = sum(1 for r in results if r.verdict == "TRUE_POSITIVE")
    fp = sum(1 for r in results if r.verdict == "FALSE_POSITIVE")
    review = sum(1 for r in results if r.verdict == "NEEDS_REVIEW")

    with _conn(db_path) as con:
        cur = con.execute(
            "INSERT INTO triage_sessions (run_at, provider, siem, total, tp, fp, review) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (run_at, provider, siem, len(results), tp, fp, review),
        )
        session_id = cur.lastrowid
        for r in results:
            con.execute(
                "INSERT INTO triage_results "
                "(session_id, alert_id, alert_title, verdict, analyst_verdict, severity, "
                "confidence, mitre_technique, reason, reasoning, provider, run_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    session_id, r.alert_id, r.alert_title, r.verdict,
                    getattr(r, "analyst_verdict", None),
                    r.severity, r.confidence_score, r.mitre_technique,
                    r.reason, r.reasoning, r.provider, run_at,
                ),
            )
    return session_id


def get_stats(
    days: int | None = None,
    siem: str | None = None,
    db_path: Path | None = None,
) -> dict:
    """Return aggregated stats from the DB."""
    init_db(db_path)
    with _conn(db_path) as con:
        where_clauses = []
        params: list = []
        if days:
            from datetime import timedelta
            cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
            where_clauses.append("s.run_at >= ?")
            params.append(cutoff)
        if siem:
            where_clauses.append("s.siem = ? COLLATE NOCASE")
            params.append(siem)

        where = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""

        sessions = con.execute(
            f"SELECT COUNT(*) as runs, SUM(total) as total, "
            f"SUM(tp) as tp, SUM(fp) as fp, SUM(review) as review "
            f"FROM triage_sessions s {where}",
            params,
        ).fetchone()

        mitre = con.execute(
            f"SELECT r.mitre_technique, COUNT(*) as cnt "
            f"FROM triage_results r "
            f"JOIN triage_sessions s ON r.session_id = s.id "
            f"{where} "
            f"AND r.mitre_technique IS NOT NULL AND r.verdict = 'TRUE_POSITIVE' "
            f"GROUP BY r.mitre_technique ORDER BY cnt DESC LIMIT 10",
            params,
        ).fetchall()

        by_siem = con.execute(
            f"SELECT s.siem, COUNT(*) as runs, SUM(s.tp) as tp, SUM(s.total) as total "
            f"FROM triage_sessions s {where} "
            f"GROUP BY s.siem",
            params,
        ).fetchall()

    return {
        "runs": sessions["runs"] or 0,
        "total": sessions["total"] or 0,
        "tp": sessions["tp"] or 0,
        "fp": sessions["fp"] or 0,
        "review": sessions["review"] or 0,
        "tp_rate": round((sessions["tp"] or 0) / (sessions["total"] or 1) * 100, 1),
        "top_mitre": [{"technique": r["mitre_technique"], "count": r["cnt"]} for r in mitre],
        "by_siem": [
            {"siem": r["siem"] or "file", "runs": r["runs"], "tp": r["tp"], "total": r["total"]}
            for r in by_siem
        ],
    }

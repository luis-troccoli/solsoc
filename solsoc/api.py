from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any, Optional

from pydantic import BaseModel as APIModel

import solsoc.config  # noqa: F401 — loads .env, so SOLSOC_API_KEY applies from the first request
from solsoc import __version__

try:
    from fastapi import Depends, FastAPI, HTTPException, Security
    from fastapi.security import APIKeyHeader
    _FASTAPI_AVAILABLE = True
except ImportError:
    _FASTAPI_AVAILABLE = False

_API_KEY_HEADER = "X-API-Key"


# Module level on purpose: with postponed annotations FastAPI can't resolve models defined
# inside create_app(), and reads the request body as a query parameter (422 on every call).
class AlertInput(APIModel):
    id: str
    title: str
    description: Optional[str] = None
    severity: Optional[str] = None
    source: Optional[str] = None
    timestamp: Optional[str] = None
    raw: dict[str, Any] = {}


class TriageRequest(APIModel):
    alerts: list[AlertInput]
    provider: str = "anthropic"


class TriageResultOut(APIModel):
    alert_id: str
    alert_title: str
    verdict: str
    severity: str
    reason: str
    reasoning: Optional[str] = None
    recommended_action: str
    confidence_score: int
    mitre_technique: Optional[str] = None
    provider: str
    error: Optional[str] = None


class TriageResponse(APIModel):
    total: int
    true_positives: int
    false_positives: int
    needs_review: int
    provider: str
    session_id: Optional[int] = None
    results: list[TriageResultOut]


class ExplainRequest(APIModel):
    alert_id: str
    alert_title: str
    verdict: str
    severity: str
    reason: str
    reasoning: Optional[str] = None
    recommended_action: str
    confidence_score: int
    mitre_technique: Optional[str] = None
    provider: str = "anthropic"


def _get_api_key_dependency():
    """Return the API key dependency — skipped if no key is configured."""
    api_key_header = APIKeyHeader(name=_API_KEY_HEADER, auto_error=False)

    def verify(key: Optional[str] = Security(api_key_header)):
        configured = os.getenv("SOLSOC_API_KEY")
        if not configured:
            return  # no key configured — open access (localhost use)
        if key != configured:
            raise HTTPException(status_code=401, detail="Invalid or missing API key. Set X-API-Key header.")
    return verify


def create_app():
    """Create and return the FastAPI application."""
    if not _FASTAPI_AVAILABLE:
        raise RuntimeError("FastAPI is not installed. Run: pip install 'solsoc[api]'")

    app = FastAPI(
        title="SolSOC API",
        description=(
            "AI-powered SOC alert triage — REST API.\n\n"
            "Set `SOLSOC_API_KEY` in `.env` to require authentication via `X-API-Key` header. "
            "If not set, the API is open (suitable for localhost use)."
        ),
        version=__version__,
        docs_url="/docs",
        redoc_url="/redoc",
    )

    auth = _get_api_key_dependency()

    # ── Endpoints ───────────────────────────────────────────────────────────────

    @app.get("/health")
    def health():
        """Check if the SolSOC API is running."""
        return {
            "status": "ok",
            "version": __version__,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    @app.post("/triage", response_model=TriageResponse)
    def triage(request: TriageRequest, _=Depends(auth)):
        """
        Triage a list of alerts and return structured verdicts.

        - **alerts**: list of alert objects
        - **provider**: `anthropic` (default) | `openai` | `gemini`
        """
        from solsoc.config import get_provider
        from solsoc.db.store import save_session
        from solsoc.triage.engine import run_triage
        from solsoc.triage.models import Alert

        if not request.alerts:
            raise HTTPException(status_code=400, detail="No alerts provided.")

        try:
            llm = get_provider(request.provider)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        alerts = [
            Alert(
                id=a.id,
                title=a.title,
                description=a.description,
                severity=a.severity,
                source=a.source,
                timestamp=a.timestamp,
                raw=a.raw,
            )
            for a in request.alerts
        ]

        try:
            report = run_triage(alerts, llm, save_to_db=False)
            session_id = save_session(report.results, llm.name, siem="api")
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Triage failed: {exc}")

        return TriageResponse(
            total=report.total,
            true_positives=report.true_positives,
            false_positives=report.false_positives,
            needs_review=report.needs_review,
            provider=report.provider,
            session_id=session_id,
            results=[
                TriageResultOut(
                    alert_id=r.alert_id,
                    alert_title=r.alert_title,
                    verdict=r.verdict,
                    severity=r.severity,
                    reason=r.reason,
                    reasoning=r.reasoning,
                    recommended_action=r.recommended_action,
                    confidence_score=r.confidence_score,
                    mitre_technique=r.mitre_technique,
                    provider=r.provider,
                    error=r.error,
                )
                for r in report.results
            ],
        )

    @app.post("/explain")
    def explain(request: ExplainRequest, _=Depends(auth)):
        """
        Get a deep-dive explanation for a previously triaged alert.
        Pass the full triage result object.
        """
        from solsoc.config import get_provider
        from solsoc.triage.explain import explain_result
        from solsoc.triage.models import TriageResult

        try:
            llm = get_provider(request.provider)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        result = TriageResult(
            alert_id=request.alert_id,
            alert_title=request.alert_title,
            verdict=request.verdict,
            severity=request.severity,
            reason=request.reason,
            reasoning=request.reasoning,
            recommended_action=request.recommended_action,
            confidence_score=request.confidence_score,
            mitre_technique=request.mitre_technique,
            provider=request.provider,
        )

        try:
            explanation = explain_result(result, llm)
            return {"alert_id": request.alert_id, "explanation": explanation}
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Explain failed: {exc}")

    @app.get("/sessions")
    def sessions(_=Depends(auth)):
        """List all triage sessions with summary stats."""
        import sqlite3

        from solsoc.db.store import get_db_path, init_db
        db_path = get_db_path()
        init_db(db_path)
        try:
            con = sqlite3.connect(str(db_path))
            con.row_factory = sqlite3.Row
            rows = con.execute(
                "SELECT id, run_at, provider, siem, total, tp, fp, review "
                "FROM triage_sessions ORDER BY run_at DESC LIMIT 50"
            ).fetchall()
            con.close()
            return {"sessions": [dict(r) for r in rows]}
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc))

    @app.get("/sessions/{session_id}")
    def session_results(session_id: int, _=Depends(auth)):
        """Get all triage results for a specific session."""
        import sqlite3

        from solsoc.db.store import get_db_path, init_db
        db_path = get_db_path()
        init_db(db_path)
        try:
            con = sqlite3.connect(str(db_path))
            con.row_factory = sqlite3.Row
            session = con.execute(
                "SELECT * FROM triage_sessions WHERE id = ?", (session_id,)
            ).fetchone()
            if not session:
                raise HTTPException(status_code=404, detail=f"Session {session_id} not found.")
            results = con.execute(
                "SELECT * FROM triage_results WHERE session_id = ?", (session_id,)
            ).fetchall()
            con.close()
            return {
                "session": dict(session),
                "results": [dict(r) for r in results],
            }
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc))

    @app.delete("/sessions/{session_id}")
    def delete_session(session_id: int, _=Depends(auth)):
        """Delete a triage session and all its results."""
        import sqlite3

        from solsoc.db.store import get_db_path, init_db
        db_path = get_db_path()
        init_db(db_path)
        try:
            con = sqlite3.connect(str(db_path))
            existing = con.execute(
                "SELECT id FROM triage_sessions WHERE id = ?", (session_id,)
            ).fetchone()
            if not existing:
                con.close()
                raise HTTPException(status_code=404, detail=f"Session {session_id} not found.")
            con.execute("DELETE FROM triage_results WHERE session_id = ?", (session_id,))
            con.execute("DELETE FROM triage_sessions WHERE id = ?", (session_id,))
            con.commit()
            con.close()
            return {"deleted": session_id}
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc))

    @app.get("/stats")
    def stats(last: Optional[int] = None, siem: Optional[str] = None, _=Depends(auth)):
        """
        Aggregated triage statistics from all past sessions.

        - **last**: filter to last N days (optional)
        - **siem**: filter by SIEM name (optional)
        """
        from solsoc.db.store import get_stats
        try:
            return get_stats(days=last, siem=siem)
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc))

    return app

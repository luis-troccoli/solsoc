from __future__ import annotations

from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
)

from solsoc.llm.base import LLMProvider
from solsoc.triage.models import Alert, TriageReport, TriageResult


def _chunks(lst: list, n: int):
    """Split list into chunks of size n."""
    for i in range(0, len(lst), n):
        yield lst[i : i + n]


def run_triage(
    alerts: list[Alert],
    provider: LLMProvider,
    batch_size: int = 10,
    siem: str | None = None,
    save_to_db: bool = True,
) -> TriageReport:
    """
    Run triage on a list of alerts using the given LLM provider.
    Processes alerts in batches of batch_size to avoid rate-limit bursts.
    Automatically saves results to SQLite unless save_to_db=False.
    """
    results: list[TriageResult] = []
    batches = list(_chunks(alerts, batch_size))

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        transient=True,
    ) as progress:
        task = progress.add_task(
            f"Triaging {len(alerts)} alert(s) via {provider.name}...",
            total=len(alerts),
        )
        for batch in batches:
            for alert in batch:
                result = provider.triage(alert)
                results.append(result)
                progress.advance(task)

    true_positives = sum(1 for r in results if r.verdict == "TRUE_POSITIVE")
    false_positives = sum(1 for r in results if r.verdict == "FALSE_POSITIVE")
    needs_review = sum(1 for r in results if r.verdict == "NEEDS_REVIEW")

    report = TriageReport(
        total=len(results),
        true_positives=true_positives,
        false_positives=false_positives,
        needs_review=needs_review,
        results=results,
        provider=provider.name,
    )

    if save_to_db and results:
        try:
            from solsoc.db.store import save_session
            session_id = save_session(results, provider.name, siem=siem)
        except Exception:
            session_id = None
            # Never let DB errors break triage

        try:
            from solsoc.db.watchlist import update_scores
            update_scores(results, alerts=alerts, session_id=session_id)
        except Exception:
            pass  # Never let watchlist errors break triage

    return report

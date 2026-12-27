from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Callable

from rich.console import Console
from rich.text import Text

from solsoc.integrations.base import SIEMIntegration
from solsoc.llm.base import LLMProvider
from solsoc.triage.models import Alert, TriageResult

console = Console()

_VERDICT_ICON = {
    "TRUE_POSITIVE": "🚨",
    "FALSE_POSITIVE": "✅",
    "NEEDS_REVIEW": "⚠️ ",
}

_VERDICT_STYLE = {
    "TRUE_POSITIVE": "bold red",
    "FALSE_POSITIVE": "bold green",
    "NEEDS_REVIEW": "bold yellow",
}

_SEV_STYLE = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
    "INFORMATIONAL": "dim",
}


def _format_result_line(result: TriageResult) -> Text:
    """Format a single triage result as a compact notification line."""
    now = datetime.now(timezone.utc).strftime("%H:%M:%S")
    icon = _VERDICT_ICON.get(result.verdict, "❓")
    verdict_style = _VERDICT_STYLE.get(result.verdict, "")
    sev_style = _SEV_STYLE.get(result.severity, "")

    line = Text()
    line.append(f"[{now}] ", style="dim")
    line.append(f"{icon} ", style="")
    line.append(f"{result.verdict:<16}", style=verdict_style)

    if result.verdict != "FALSE_POSITIVE":
        line.append(f" {result.severity:<12}", style=sev_style)
    else:
        line.append(" " * 13)

    line.append(
        f" — {result.alert_title}",
        style="bold" if result.verdict == "TRUE_POSITIVE" else "",
    )

    if result.verdict in ("TRUE_POSITIVE", "NEEDS_REVIEW"):
        line.append(f"\n{'':>10}  → {result.recommended_action}", style="dim")

    return line


def run_live_feed(
    integrations: list[SIEMIntegration] | SIEMIntegration,
    provider: LLMProvider,
    interval_seconds: int = 60,
    batch_size: int = 10,
    on_result: Callable[[TriageResult], None] | None = None,
    webhook_url: str | None = None,
) -> None:
    """
    Continuously poll one or more SIEMs, triage new alerts, and print
    compact notification lines as results arrive. Press Ctrl+C to stop.
    """
    from solsoc.triage.engine import run_triage

    # Normalize to list
    if isinstance(integrations, SIEMIntegration):
        integrations = [integrations]

    seen_ids: set[str] = set()
    siem_label = " + ".join(i.name for i in integrations)

    console.print()
    console.rule("[bold blue]SolSOC — Live Feed[/bold blue]")
    console.print(
        f"  Monitoring [bold]{siem_label}[/bold] — "
        f"checking every [bold]{interval_seconds}s[/bold]. "
        f"Press [bold]Ctrl+C[/bold] to stop.\n"
    )
    console.print(
        "  [dim]"
        "🚨 TRUE_POSITIVE  "
        "⚠️  NEEDS_REVIEW  "
        "✅ FALSE_POSITIVE"
        "[/dim]\n"
    )

    try:
        while True:
            try:
                # Fetch from all SIEMs — parallel if multiple
                if len(integrations) == 1:
                    all_alerts: list[Alert] = integrations[0].fetch_alerts(limit=100)
                else:
                    from solsoc.integrations.multi import fetch_all
                    all_alerts = fetch_all(integrations, limit=100)

                new_alerts = [a for a in all_alerts if a.id not in seen_ids]

                if new_alerts:
                    report = run_triage(
                        new_alerts,
                        provider,
                        batch_size=batch_size,
                        save_to_db=True,
                        siem=siem_label,
                    )

                    for result in report.results:
                        seen_ids.add(result.alert_id)
                        console.print(_format_result_line(result))
                        if on_result:
                            on_result(result)

                    if webhook_url and report.true_positives > 0:
                        try:
                            from solsoc.notify import send_webhook
                            send_webhook(report, webhook_url=webhook_url)
                        except Exception as exc:
                            console.print(f"  [dim yellow]Webhook error: {exc}[/dim yellow]")
                else:
                    now = datetime.now(timezone.utc).strftime("%H:%M:%S")
                    console.print(
                        f"[dim][{now}] No new alerts — next check in {interval_seconds}s[/dim]"
                    )

            except Exception as exc:
                now = datetime.now(timezone.utc).strftime("%H:%M:%S")
                console.print(f"[dim red][{now}] Feed error: {exc}[/dim red]")

            time.sleep(interval_seconds)

    except KeyboardInterrupt:
        console.print()
        console.rule("[bold blue]Live feed stopped[/bold blue]")

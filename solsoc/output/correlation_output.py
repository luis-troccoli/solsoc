from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from solsoc.triage.correlate import CorrelatedIncident
from solsoc.triage.models import TriageResult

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

_SEV_BORDER = {
    "CRITICAL": "red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
    "INFORMATIONAL": "dim",
}


def print_correlation_report(
    incidents: list[CorrelatedIncident],
    uncorrelated: list[TriageResult],
) -> None:
    """Print correlated incidents and remaining uncorrelated results."""
    console.print()
    console.rule("[bold blue]SolSOC — Correlation Report[/bold blue]")
    console.print()

    if incidents:
        console.print(
            f"  [bold]{len(incidents)}[/bold] incident(s) detected — "
            f"[bold]{sum(len(i.alerts) for i in incidents)}[/bold] alerts correlated\n"
        )

    for incident in incidents:
        _print_incident(incident)

    if uncorrelated:
        console.print()
        console.rule("[dim]Uncorrelated alerts[/dim]")
        console.print()
        for result in uncorrelated:
            icon = _VERDICT_ICON.get(result.verdict, "❓")
            verdict_style = _VERDICT_STYLE.get(result.verdict, "")
            sev_style = _SEV_STYLE.get(result.severity, "")
            line = Text()
            line.append(f"  {icon} ", style="")
            line.append(f"{result.verdict:<16}", style=verdict_style)
            line.append(f" {result.severity:<12}", style=sev_style)
            line.append(f" — {result.alert_title}")
            console.print(line)

    console.print()


def _print_incident(incident: CorrelatedIncident) -> None:
    """Print a single correlated incident."""
    border = _SEV_BORDER.get(incident.severity, "blue")

    # Header line
    header_parts = [f"🔗 Incident #{incident.incident_id} — {len(incident.alerts)} alerts correlated"]
    meta = []
    if incident.host:
        meta.append(f"Host: {incident.host}")
    if incident.user:
        meta.append(f"User: {incident.user}")
    if incident.window_start and incident.window_end:
        meta.append(
            f"Window: {incident.window_start.strftime('%H:%M')} → "
            f"{incident.window_end.strftime('%H:%M')} UTC"
        )
    if meta:
        header_parts.append("   " + " | ".join(meta))

    content_lines = []

    # Individual alerts
    for result in incident.results:
        icon = _VERDICT_ICON.get(result.verdict, "❓")
        verdict_style = _VERDICT_STYLE.get(result.verdict, "")
        sev_style = _SEV_STYLE.get(result.severity, "")
        line = Text()
        line.append(f"  {icon} ")
        line.append(f"{result.verdict:<16}", style=verdict_style)
        line.append(f" {result.severity:<10}", style=sev_style)
        line.append(f" — {result.alert_title}")
        content_lines.append(line)

    # MITRE techniques
    if incident.mitre_techniques:
        mitre_text = Text()
        mitre_text.append("\n  MITRE: ", style="dim")
        mitre_text.append(", ".join(incident.mitre_techniques), style="dim")
        content_lines.append(mitre_text)

    # LLM combined assessment
    if incident.assessment:
        assessment_text = Text()
        assessment_text.append("\n  📋 Assessment: ", style="bold")
        assessment_text.append(incident.assessment)
        content_lines.append(assessment_text)

    if incident.recommended_action:
        action_text = Text()
        action_text.append("  → ", style="bold")
        action_text.append(incident.recommended_action)
        content_lines.append(action_text)

    # Combine into panel
    panel_content = Text()
    for i, line in enumerate(content_lines):
        panel_content.append_text(line)
        if i < len(content_lines) - 1:
            panel_content.append("\n")

    console.print(Panel(
        panel_content,
        title=" | ".join(header_parts),
        title_align="left",
        border_style=border,
        padding=(0, 1),
    ))
    console.print()

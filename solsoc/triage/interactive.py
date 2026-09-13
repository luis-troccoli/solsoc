from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from solsoc.triage.models import Alert, TriageResult

console = Console()

_VERDICT_COLOR = {
    "TRUE_POSITIVE": "bold red",
    "FALSE_POSITIVE": "bold green",
    "NEEDS_REVIEW": "bold yellow",
}

_SEV_COLOR = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
    "INFORMATIONAL": "dim",
}


@dataclass
class InteractiveDecision:
    alert_id: str
    llm_verdict: str
    analyst_verdict: str   # what the analyst decided
    accepted: bool         # True if analyst agreed with LLM


def run_interactive_triage(
    alerts: list[Alert],
    triage_fn,
    provider_name: str,
    output_path: str | None = None,
) -> list[InteractiveDecision]:
    """
    Triage alerts one by one, showing each LLM verdict and waiting for analyst input.
    Returns a list of InteractiveDecision for each alert processed.
    triage_fn: callable(alert) -> TriageResult
    """
    decisions: list[InteractiveDecision] = []
    total = len(alerts)

    console.print()
    console.rule("[bold blue]SolSOC — Interactive Triage Mode[/bold blue]")
    console.print(f"  [dim]{total} alert(s) to review. Commands: [bold]A[/bold]ccept  "
                  f"[bold]R[/bold]eject (FP)  [bold]N[/bold]eeds review  "
                  f"[bold]S[/bold]kip  [bold]Q[/bold]uit[/dim]")
    console.print()

    for i, alert in enumerate(alerts, 1):
        console.rule(f"[dim]Alert {i} of {total} — {alert.id}[/dim]")
        console.print(f"  [bold]Title:[/bold]    {alert.title}")
        if alert.source:
            console.print(f"  [bold]Source:[/bold]   {alert.source}")
        if alert.timestamp:
            console.print(f"  [bold]Time:[/bold]     {alert.timestamp}")
        if alert.severity:
            console.print(f"  [bold]Severity:[/bold] {alert.severity} (reported by SIEM)")
        console.print()
        console.print("  [dim]Triaging...[/dim]", end="\r")

        result: TriageResult = triage_fn(alert)

        verdict_text = Text(result.verdict, style=_VERDICT_COLOR.get(result.verdict, ""))
        sev_text = Text(result.severity, style=_SEV_COLOR.get(result.severity, ""))

        panel_content = (
            f"[bold]Verdict:[/bold]    {verdict_text}  "
            f"[bold]Severity:[/bold] {sev_text}  "
            f"[bold]Confidence:[/bold] {result.confidence_score}%\n"
        )
        if result.mitre_technique:
            panel_content += f"[bold]MITRE:[/bold]      [dim]{result.mitre_technique}[/dim]\n"
        if result.reasoning:
            panel_content += f"[bold]Reasoning:[/bold]  {result.reasoning}\n"
        panel_content += f"[bold]Reason:[/bold]     {result.reason}\n"
        panel_content += f"[bold]Action:[/bold]     {result.recommended_action}"

        console.print(Panel(panel_content, title="🤖 LLM Verdict", border_style="blue"))

        while True:
            console.print(
                "\n  [bold]Your call:[/bold] "
                "[[bold green]A[/bold green]]ccept  "
                "[[bold red]R[/bold red]]eject (FP)  "
                "[[bold yellow]N[/bold yellow]]eeds review  "
                "[[dim]S[/dim]]kip  "
                "[[dim]Q[/dim]]uit"
            )
            try:
                choice = input("  > ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                choice = "q"

            if choice in ("a", "accept", ""):
                analyst_verdict = result.verdict
                accepted = True
                console.print(f"  ✅ [green]Accepted as {result.verdict}[/green]")
                break
            elif choice in ("r", "reject"):
                analyst_verdict = "FALSE_POSITIVE"
                accepted = False
                console.print("  ✅ [green]Marked as FALSE_POSITIVE[/green]")
                break
            elif choice in ("n", "needs review", "needs_review"):
                analyst_verdict = "NEEDS_REVIEW"
                accepted = result.verdict == "NEEDS_REVIEW"
                console.print("  ✅ [yellow]Marked as NEEDS_REVIEW[/yellow]")
                break
            elif choice in ("s", "skip"):
                analyst_verdict = result.verdict
                accepted = True
                console.print("  ⏭  [dim]Skipped[/dim]")
                break
            elif choice in ("q", "quit"):
                console.print("\n  [dim]Quitting interactive mode — saving progress...[/dim]")
                _save_decisions(decisions, output_path)
                return decisions
            else:
                console.print("  [red]Invalid input.[/red] Press A, R, N, S, or Q.")

        decisions.append(InteractiveDecision(
            alert_id=alert.id,
            llm_verdict=result.verdict,
            analyst_verdict=analyst_verdict,
            accepted=accepted,
        ))
        console.print()

    console.rule("[bold blue]Interactive triage complete[/bold blue]")
    agreed = sum(1 for d in decisions if d.accepted)
    console.print(
        f"  Reviewed: [bold]{len(decisions)}[/bold]  |  "
        f"[green]Agreed with LLM: {agreed}[/green]  |  "
        f"[yellow]Overridden: {len(decisions) - agreed}[/yellow]"
    )
    console.print()

    _save_decisions(decisions, output_path)
    return decisions


def _save_decisions(decisions: list[InteractiveDecision], output_path: str | None) -> None:
    if not decisions:
        return
    data = [
        {
            "alert_id": d.alert_id,
            "llm_verdict": d.llm_verdict,
            "analyst_verdict": d.analyst_verdict,
            "accepted": d.accepted,
        }
        for d in decisions
    ]
    path = Path(output_path) if output_path else Path("interactive_session.json")
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    console.print(f"  [dim]Session saved to: {path}[/dim]")

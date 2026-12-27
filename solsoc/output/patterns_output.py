from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from solsoc.triage.patterns import AttackPattern

console = Console()

_SEV_BORDER = {
    "CRITICAL": "red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
}

_SEV_STYLE = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
}


def print_patterns_report(patterns: list[AttackPattern], days: int) -> None:
    """Print detected attack patterns to terminal."""
    console.print()
    console.rule("[bold blue]SolSOC — Attack Pattern Detection[/bold blue]")
    console.print()

    if not patterns:
        console.print(
            f"  [green]No multi-stage attack patterns detected[/green] in the last {days} day(s).\n"
            "  Patterns are detected when multiple MITRE techniques appear across "
            "separate triage sessions.\n"
            "  Run more triages to build up history for pattern detection."
        )
        console.print()
        return

    console.print(
        f"  [bold red]{len(patterns)}[/bold red] attack pattern(s) detected "
        f"across the last {days} day(s).\n"
    )

    for pattern in patterns:
        _print_pattern(pattern)


def _print_pattern(pattern: AttackPattern) -> None:
    """Print a single attack pattern."""
    border = _SEV_BORDER.get(pattern.severity, "blue")
    sev_style = _SEV_STYLE.get(pattern.severity, "")

    attack_name = getattr(pattern, "_attack_name", None) or "Multi-stage attack pattern"
    header = f"⚠️  Pattern #{pattern.pattern_id} — {attack_name}"

    content = Text()

    # Metadata
    meta_parts = [
        f"Sessions: {len(pattern.sessions)}",
        f"Alerts: {pattern.alert_count}",
    ]
    if pattern.first_seen and pattern.last_seen:
        duration = pattern.last_seen - pattern.first_seen
        hours = int(duration.total_seconds() // 3600)
        minutes = int((duration.total_seconds() % 3600) // 60)
        meta_parts.append(
            f"Time span: {pattern.first_seen.strftime('%Y-%m-%d %H:%M')} → "
            f"{pattern.last_seen.strftime('%H:%M')} UTC ({hours}h {minutes}m)"
        )
    content.append("  " + " | ".join(meta_parts) + "\n", style="dim")
    content.append("  Severity: ", style="")
    content.append(pattern.severity + "\n\n", style=sev_style)

    # MITRE chain
    content.append("  MITRE technique chain:\n", style="bold")
    for i, technique in enumerate(pattern.mitre_chain, 1):
        arrow = "  →" if i > 1 else "   "
        content.append(f"{arrow} {technique}\n", style="dim")

    # Alert titles
    content.append("\n  Alerts involved:\n", style="bold")
    for title in pattern.alert_titles[:8]:
        content.append(f"  • {title}\n", style="")
    if len(pattern.alert_titles) > 8:
        content.append(f"  ... and {len(pattern.alert_titles) - 8} more\n", style="dim")

    # LLM assessment
    if pattern.assessment:
        content.append("\n  📋 Assessment:\n", style="bold")
        content.append(f"  {pattern.assessment}\n", style="")

    if pattern.recommended_action:
        content.append(f"\n  → {pattern.recommended_action}", style="bold")

    console.print(Panel(
        content,
        title=header,
        title_align="left",
        border_style=border,
        padding=(0, 1),
    ))
    console.print()

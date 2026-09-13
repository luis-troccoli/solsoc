from __future__ import annotations

from rich import box
from rich.console import Console
from rich.table import Table

console = Console()


def print_stats(stats: dict, label: str = "All time") -> None:
    """Print aggregated triage stats to the terminal."""
    console.print()
    console.rule(f"[bold blue]SolSOC — Stats ({label})[/bold blue]")
    console.print(
        f"  Runs: [bold]{stats['runs']}[/bold]  |  "
        f"Total alerts: [bold]{stats['total']}[/bold]  |  "
        f"[red]TP: {stats['tp']}[/red]  |  "
        f"[green]FP: {stats['fp']}[/green]  |  "
        f"[yellow]Review: {stats['review']}[/yellow]  |  "
        f"TP rate: [bold]{stats['tp_rate']}%[/bold]"
    )
    console.print()

    if stats.get("by_siem"):
        t = Table(box=box.SIMPLE, show_header=True, header_style="bold blue")
        t.add_column("SIEM", style="dim")
        t.add_column("Runs", justify="right")
        t.add_column("Total", justify="right")
        t.add_column("TP", justify="right", style="red")
        t.add_column("TP rate", justify="right")
        for row in stats["by_siem"]:
            tp_rate = round(row["tp"] / (row["total"] or 1) * 100, 1)
            t.add_row(
                row["siem"] or "file",
                str(row["runs"]),
                str(row["total"]),
                str(row["tp"]),
                f"{tp_rate}%",
            )
        console.print(t)

    if stats.get("top_mitre"):
        console.print("[bold]Top MITRE ATT&CK techniques (true positives):[/bold]")
        for item in stats["top_mitre"]:
            console.print(f"  [dim]{item['technique']}[/dim] — {item['count']} alert(s)")
        console.print()

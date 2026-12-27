from __future__ import annotations

import re
import sqlite3
from collections import defaultdict
from pathlib import Path

from rich.console import Console
from rich.prompt import Confirm
from rich.rule import Rule

console = Console()

_IGNORE_FILENAME = ".solsocignore"
_MIN_OCCURRENCES = 3  # minimum override count to flag a pattern


def _find_ignore_file() -> Path:
    """Return the .solsocignore path to write to (cwd preferred)."""
    cwd = Path.cwd() / _IGNORE_FILENAME
    if cwd.exists():
        return cwd
    return cwd  # default to cwd even if it doesn't exist yet


def _load_overrides(db_path: Path) -> list[dict]:
    """
    Load all cases where analyst_verdict differs from llm verdict (i.e. overrides).
    Returns list of {alert_title, llm_verdict, analyst_verdict, source} dicts.
    """
    if not db_path.exists():
        return []
    try:
        con = sqlite3.connect(str(db_path))
        con.row_factory = sqlite3.Row
        rows = con.execute(
            """
            SELECT r.alert_title, r.verdict as llm_verdict, r.analyst_verdict,
                   s.siem as source
            FROM triage_results r
            JOIN triage_sessions s ON r.session_id = s.id
            WHERE r.analyst_verdict IS NOT NULL
              AND r.analyst_verdict != r.verdict
            """
        ).fetchall()
        con.close()
        return [dict(r) for r in rows]
    except Exception:
        return []


def _extract_title_pattern(title: str) -> str:
    """Normalize alert title to a pattern for grouping."""
    # Remove IDs, IPs, timestamps, numbers for grouping
    pattern = re.sub(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", "<IP>", title)
    pattern = re.sub(r"\b[0-9a-f]{32,64}\b", "<HASH>", pattern, flags=re.IGNORECASE)
    pattern = re.sub(r"\b\d{4,}\b", "<ID>", pattern)
    return pattern.strip()


def _analyze_patterns(overrides: list[dict]) -> list[dict]:
    """
    Group overrides by title pattern and verdict pair.
    Returns patterns with enough occurrences to be actionable.
    """
    groups: dict[tuple, list] = defaultdict(list)
    for o in overrides:
        key = (_extract_title_pattern(o["alert_title"]), o["llm_verdict"], o["analyst_verdict"])
        groups[key].append(o)

    patterns = []
    for (title_pattern, llm_verdict, analyst_verdict), items in groups.items():
        if len(items) >= _MIN_OCCURRENCES:
            patterns.append({
                "title_pattern": title_pattern,
                "llm_verdict": llm_verdict,
                "analyst_verdict": analyst_verdict,
                "count": len(items),
                "sample_title": items[0]["alert_title"],
                "source": items[0].get("source") or "unknown",
            })

    return sorted(patterns, key=lambda p: p["count"], reverse=True)


def _make_suggestion(pattern: dict) -> dict:
    """
    Generate a concrete suggestion for a pattern.
    Returns {type, description, action, rule} dict.
    """
    llm = pattern["llm_verdict"]
    analyst = pattern["analyst_verdict"]
    title = pattern["title_pattern"]
    count = pattern["count"]

    # If analyst always marks FP → suggest .solsocignore rule
    if analyst == "FALSE_POSITIVE":
        # Use sample title for the rule (cleaner than pattern with placeholders)
        sample = pattern["sample_title"]
        # Extract a meaningful substring for the rule
        words = sample.split()[:5]
        rule_title = " ".join(words)
        return {
            "type": "ignore",
            "description": (
                f'LLM said {llm} — you marked FALSE_POSITIVE {count} times\n'
                f'  Alert pattern: "{title}"'
            ),
            "action": f'Add to .solsocignore:\n  title:"{rule_title}"',
            "rule": f'title:"{rule_title}"',
        }

    # If analyst escalates (NR → TP or FP → TP) → suggest context update
    if analyst == "TRUE_POSITIVE" and llm in ("NEEDS_REVIEW", "FALSE_POSITIVE"):
        return {
            "type": "context",
            "description": (
                f'LLM said {llm} — you escalated to TRUE_POSITIVE {count} times\n'
                f'  Alert pattern: "{title}"'
            ),
            "action": (
                f'Add to your org context (solsoc config):\n'
                f'  "Alerts matching \'{title[:60]}\' are typically TRUE_POSITIVE in this environment"'
            ),
            "rule": None,
        }

    # Default → general prompt tuning suggestion
    return {
        "type": "context",
        "description": (
            f'LLM said {llm} — you changed to {analyst} {count} times\n'
            f'  Alert pattern: "{title}"'
        ),
        "action": (
            f'Consider updating your org context to clarify how "{title[:60]}" '
            f'should be treated in your environment.'
        ),
        "rule": None,
    }


def _append_to_ignore(rule: str, ignore_path: Path) -> None:
    """Append a rule to .solsocignore, creating the file if needed."""
    if ignore_path.exists():
        content = ignore_path.read_text(encoding="utf-8")
        if rule in content:
            return  # already there
        ignore_path.write_text(content.rstrip() + f"\n{rule}\n", encoding="utf-8")
    else:
        ignore_path.write_text(
            f"# SolSOC ignore rules — auto-generated by solsoc tune\n{rule}\n",
            encoding="utf-8",
        )


def run_tune(db_path: Path | None = None) -> None:
    """
    Analyze override history and interactively suggest improvements.
    """
    from solsoc.db.store import get_db_path
    path = db_path or get_db_path()

    console.print()
    console.rule("[bold blue]SolSOC Tune[/bold blue]")
    console.print()

    overrides = _load_overrides(path)
    if not overrides:
        console.print(
            "[yellow]No override history found.[/yellow]\n"
            "  Run [bold]solsoc interactive[/bold] to triage alerts and override LLM verdicts.\n"
            "  SolSOC learns from your corrections over time."
        )
        return

    patterns = _analyze_patterns(overrides)
    total_overrides = len(overrides)
    console.print(
        f"  Analyzed [bold]{total_overrides}[/bold] override(s) from your triage history.\n"
    )

    if not patterns:
        console.print(
            "[green]No consistent patterns found.[/green]\n"
            f"  You've overridden the LLM {total_overrides} time(s), but no pattern "
            f"appears {_MIN_OCCURRENCES}+ times yet.\n"
            "  Keep triaging — tune works best with more data."
        )
        return

    console.print(
        f"  [bold]{len(patterns)}[/bold] pattern(s) detected where you consistently "
        f"override the LLM:\n"
    )

    applied = 0
    skipped = 0
    ignore_path = _find_ignore_file()

    for i, pattern in enumerate(patterns, 1):
        suggestion = _make_suggestion(pattern)
        console.print(Rule(f"[dim]Pattern {i} of {len(patterns)}[/dim]"))
        console.print()
        console.print(f"  [bold]Observation:[/bold] {suggestion['description']}")
        console.print(f"  [bold]Suggestion:[/bold]  {suggestion['action']}")
        console.print()

        apply = Confirm.ask("  Apply this suggestion?", default=True)

        if apply:
            if suggestion["type"] == "ignore" and suggestion["rule"]:
                _append_to_ignore(suggestion["rule"], ignore_path)
                console.print(
                    f"  [green]✓[/green] Rule added to [dim]{ignore_path}[/dim]"
                )
            else:
                console.print(
                    "  [green]✓[/green] Noted — update your context with: "
                    "[bold]solsoc config[/bold]"
                )
            applied += 1
        else:
            console.print("  [dim]⏭  Skipped[/dim]")
            skipped += 1
        console.print()

    console.rule("[dim]Done[/dim]")
    console.print(
        f"\n  [green]{applied}[/green] applied · "
        f"[dim]{skipped}[/dim] skipped\n"
    )

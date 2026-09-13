from __future__ import annotations

import re
from pathlib import Path

from solsoc.triage.models import Alert

_IGNORE_FILENAME = ".solsocignore"


def _find_ignore_file() -> Path | None:
    """Look for .solsocignore in cwd, then home directory."""
    cwd = Path.cwd() / _IGNORE_FILENAME
    if cwd.exists():
        return cwd
    home = Path.home() / ".solsoc" / _IGNORE_FILENAME
    if home.exists():
        return home
    return None


def _parse_rules(content: str) -> list[dict]:
    """Parse .solsocignore into a list of rule dicts."""
    rules = []
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # Parse key:value pairs on the same line
        rule: dict[str, str] = {}
        for token in re.findall(r'(\w+):(".*?"|\S+)', line):
            key, value = token
            rule[key.lower()] = value.strip('"')
        if rule:
            rules.append(rule)
    return rules


def _alert_matches_rule(alert: Alert, rule: dict) -> bool:
    """Check if an alert matches a single ignore rule. All keys must match."""
    for key, value in rule.items():
        if key == "title":
            if value.lower() not in (alert.title or "").lower():
                return False
        elif key == "source":
            if value.lower() not in (alert.source or "").lower():
                return False
        elif key == "id":
            if alert.id != value:
                return False
        elif key == "severity":
            if (alert.severity or "").lower() != value.lower():
                return False
    return True


def apply_ignore(alerts: list[Alert], ignore_path: Path | None = None) -> tuple[list[Alert], int]:
    """
    Filter out alerts matching rules in .solsocignore.
    Returns (filtered_alerts, ignored_count).
    If no ignore file is found, returns all alerts unchanged.
    """
    path = ignore_path or _find_ignore_file()
    if not path or not path.exists():
        return alerts, 0

    content = path.read_text(encoding="utf-8")
    rules = _parse_rules(content)
    if not rules:
        return alerts, 0

    kept = []
    ignored = 0
    for alert in alerts:
        if any(_alert_matches_rule(alert, rule) for rule in rules):
            ignored += 1
        else:
            kept.append(alert)

    return kept, ignored

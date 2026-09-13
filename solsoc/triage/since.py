from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from solsoc.triage.models import Alert


def parse_since(raw: str) -> datetime:
    """
    Parse a --since value like '15h', '8h', '30m', '2d' into a UTC datetime.
    Returns the cutoff datetime (now minus the duration).
    """
    raw = raw.strip().lower()
    m = re.match(r"^(\d+(?:\.\d+)?)(h|m|d)$", raw)
    if not m:
        raise ValueError(
            f"Could not parse '--since {raw}'. "
            f"Use formats like '15h', '8h', '30m', '2d'."
        )
    value, unit = float(m.group(1)), m.group(2)
    if unit == "h":
        delta = timedelta(hours=value)
    elif unit == "m":
        delta = timedelta(minutes=value)
    elif unit == "d":
        delta = timedelta(days=value)
    else:
        raise ValueError(f"Unknown time unit '{unit}'.")

    return datetime.now(timezone.utc) - delta


def filter_since(alerts: list[Alert], since: str) -> list[Alert]:
    """
    Filter alerts to only those with a timestamp after the --since cutoff.
    Alerts without a timestamp are always included.
    """
    cutoff = parse_since(since)
    filtered = []
    for alert in alerts:
        if not alert.timestamp:
            filtered.append(alert)
            continue
        try:
            alert_dt = datetime.fromisoformat(
                alert.timestamp.replace("Z", "+00:00")
            )
            if alert_dt.tzinfo is None:
                alert_dt = alert_dt.replace(tzinfo=timezone.utc)
        except (ValueError, AttributeError):
            filtered.append(alert)
            continue

        if alert_dt >= cutoff:
            filtered.append(alert)

    return filtered

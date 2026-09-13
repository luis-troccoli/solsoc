from __future__ import annotations

import re
from datetime import datetime, timezone


def parse_time(raw: str) -> datetime:
    """
    Parse a time string in 12h (am/pm) or 24h format, with optional date.
    Supports:
      "8:00am", "8:00AM", "8:30pm", "2:30 PM"
      "08:00", "14:30"
      "2026-09-10 08:00am", "2026-09-10 14:00"
    Returns a timezone-aware datetime (UTC).
    """
    raw = raw.strip()
    now = datetime.now(timezone.utc)

    # Try to extract date prefix (YYYY-MM-DD)
    date_match = re.match(r"^(\d{4}-\d{2}-\d{2})\s+(.+)$", raw)
    if date_match:
        date_str, time_str = date_match.group(1), date_match.group(2)
        date_part = datetime.strptime(date_str, "%Y-%m-%d")
    else:
        date_part = None
        time_str = raw

    # Normalize am/pm — strip spaces between time and meridiem
    time_str_clean = re.sub(r"\s*(am|pm)\s*$", r"\1", time_str.strip(), flags=re.IGNORECASE)

    # Try 12h format with am/pm
    m = re.match(r"^(\d{1,2}):(\d{2})\s*(am|pm)$", time_str_clean, re.IGNORECASE)
    if m:
        hour, minute, meridiem = int(m.group(1)), int(m.group(2)), m.group(3).lower()
        if meridiem == "pm" and hour != 12:
            hour += 12
        elif meridiem == "am" and hour == 12:
            hour = 0
        year = date_part.year if date_part else now.year
        month = date_part.month if date_part else now.month
        day = date_part.day if date_part else now.day
        return datetime(year, month, day, hour, minute, tzinfo=timezone.utc)

    # Try 24h format
    m24 = re.match(r"^(\d{1,2}):(\d{2})$", time_str_clean)
    if m24:
        hour, minute = int(m24.group(1)), int(m24.group(2))
        year = date_part.year if date_part else now.year
        month = date_part.month if date_part else now.month
        day = date_part.day if date_part else now.day
        return datetime(year, month, day, hour, minute, tzinfo=timezone.utc)

    raise ValueError(
        f"Could not parse time '{raw}'. "
        f"Use formats like '8:00am', '2:30pm', '14:00', or '2026-09-10 8:00am'."
    )


def filter_by_time(
    alerts: list,
    from_time: str | None,
    to_time: str | None,
) -> list:
    """
    Filter a list of Alert objects by timestamp range.
    Alerts without a timestamp are always included.
    """
    if not from_time and not to_time:
        return alerts

    from_dt = parse_time(from_time) if from_time else None
    to_dt = parse_time(to_time) if to_time else None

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

        if from_dt and alert_dt < from_dt:
            continue
        if to_dt and alert_dt > to_dt:
            continue
        filtered.append(alert)

    return filtered

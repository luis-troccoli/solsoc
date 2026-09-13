from __future__ import annotations

import json
import platform
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

_SCHEDULE_FILE = Path.home() / ".solsoc" / "schedules.json"
_SYSTEM = platform.system()  # 'Windows', 'Linux', 'Darwin'


def _load_schedules() -> dict:
    if _SCHEDULE_FILE.exists():
        return json.loads(_SCHEDULE_FILE.read_text(encoding="utf-8"))
    return {}


def _save_schedules(schedules: dict) -> None:
    _SCHEDULE_FILE.parent.mkdir(parents=True, exist_ok=True)
    _SCHEDULE_FILE.write_text(json.dumps(schedules, indent=2), encoding="utf-8")


def _parse_times(at_str: str) -> list[tuple[int, int]]:
    """Parse '8:00am,2:00pm' into list of (hour, minute) tuples in 24h."""
    times = []
    for part in at_str.split(","):
        part = part.strip()
        m = re.match(r"^(\d{1,2}):(\d{2})\s*(am|pm)$", part, re.IGNORECASE)
        if m:
            hour, minute, meridiem = int(m.group(1)), int(m.group(2)), m.group(3).lower()
            if meridiem == "pm" and hour != 12:
                hour += 12
            elif meridiem == "am" and hour == 12:
                hour = 0
            times.append((hour, minute))
        else:
            m24 = re.match(r"^(\d{1,2}):(\d{2})$", part)
            if m24:
                times.append((int(m24.group(1)), int(m24.group(2))))
            else:
                raise ValueError(f"Could not parse time '{part}'. Use formats like '8:00am' or '14:00'.")
    return times


def _interval_to_cron(interval_str: str) -> str:
    """Convert '6h', '30m', '2h' to cron expression."""
    m = re.match(r"^(\d+)(h|m)$", interval_str.lower())
    if not m:
        raise ValueError(f"Invalid interval '{interval_str}'. Use formats like '6h' or '30m'.")
    value, unit = int(m.group(1)), m.group(2)
    if unit == "h":
        if value >= 24:
            raise ValueError("Interval must be less than 24h. Use --at for daily schedules.")
        return f"0 */{value} * * *"
    else:
        return f"*/{value} * * * *"


def _solsoc_cmd(siem: str, extra_args: str = "") -> str:
    """Build the solsoc pull command to schedule."""
    python = sys.executable
    return f"{python} -m solsoc pull {siem} {extra_args}".strip()


def add_schedule(
    siem: str,
    interval: str | None = None,
    at: str | None = None,
    extra_args: str = "",
    webhook: str | None = None,
    email: str | None = None,
) -> str:
    """Add a schedule for a SIEM. Returns a description of what was scheduled."""
    if not interval and not at:
        raise ValueError("Provide either --interval (e.g. 6h) or --at (e.g. '8:00am,8:00pm')")
    if interval and at:
        raise ValueError("Use either --interval or --at, not both.")

    cmd = _solsoc_cmd(siem, extra_args)
    if webhook:
        cmd += f" --webhook {webhook}"

    schedules = _load_schedules()

    if _SYSTEM == "Windows":
        description = _schedule_windows(siem, interval, at, cmd, email)
    else:
        description = _schedule_unix(siem, interval, at, cmd, email)

    schedules[siem] = {
        "siem": siem,
        "interval": interval,
        "at": at,
        "cmd": cmd,
        "webhook": webhook,
        "email": email,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "platform": _SYSTEM,
    }
    _save_schedules(schedules)
    return description


def _schedule_unix(
    siem: str,
    interval: str | None,
    at: str | None,
    cmd: str,
    email: str | None,
) -> str:
    """Add a cron job on Linux/macOS."""
    if interval:
        cron_expr = _interval_to_cron(interval)
        description = f"every {interval}"
    else:
        times = _parse_times(at)
        hours = ",".join(str(h) for h, _ in times)
        minutes = ",".join(str(m) for _, m in times)
        cron_expr = f"{minutes} {hours} * * *"
        description = f"at {at} daily"

    mail_env = f"MAILTO={email}\n" if email else "MAILTO=''\n"
    cron_line = f"{cron_expr} {cmd} # solsoc-{siem}"

    # Read existing crontab, remove old solsoc entry for this siem, add new one
    try:
        existing = subprocess.check_output(["crontab", "-l"], stderr=subprocess.DEVNULL).decode()
    except subprocess.CalledProcessError:
        existing = ""

    lines = [l for l in existing.splitlines() if f"# solsoc-{siem}" not in l]
    # Add MAILTO at top if not present
    if not any(l.startswith("MAILTO") for l in lines):
        lines.insert(0, mail_env.strip())
    lines.append(cron_line)

    new_crontab = "\n".join(lines) + "\n"
    proc = subprocess.run(["crontab", "-"], input=new_crontab.encode(), capture_output=True)
    if proc.returncode != 0:
        raise RuntimeError(f"Failed to update crontab: {proc.stderr.decode()}")

    return description


def _schedule_windows(
    siem: str,
    interval: str | None,
    at: str | None,
    cmd: str,
    email: str | None,
) -> str:
    """Add a Windows Task Scheduler task."""
    task_name = f"SolSOC-{siem}"

    if interval:
        m = re.match(r"^(\d+)(h|m)$", interval.lower())
        if not m:
            raise ValueError(f"Invalid interval '{interval}'.")
        value, unit = int(m.group(1)), m.group(2)
        schedule_args = [
            "/sc", "MINUTE" if unit == "m" else "HOURLY",
            "/mo", str(value),
        ]
        description = f"every {interval}"
    else:
        times = _parse_times(at)
        # Windows Task Scheduler supports one time per task — create one task per time
        for hour, minute in times:
            time_str = f"{hour:02d}:{minute:02d}"
            t_name = f"{task_name}-{time_str.replace(':', '')}"
            subprocess.run([
                "schtasks", "/create", "/tn", t_name,
                "/tr", cmd, "/sc", "DAILY", "/st", time_str,
                "/f",
            ], check=True, capture_output=True)
        description = f"at {at} daily"
        return description

    subprocess.run([
        "schtasks", "/create", "/tn", task_name,
        "/tr", cmd, *schedule_args, "/f",
    ], check=True, capture_output=True)
    return description


def remove_schedule(siem: str | None = None, all_schedules: bool = False) -> list[str]:
    """Remove one or all schedules. Returns list of removed SIEMs."""
    schedules = _load_schedules()
    to_remove = list(schedules.keys()) if all_schedules else ([siem] if siem else [])
    removed = []

    for s in to_remove:
        if s not in schedules:
            continue
        if _SYSTEM == "Windows":
            _remove_windows(s)
        else:
            _remove_unix(s)
        del schedules[s]
        removed.append(s)

    _save_schedules(schedules)
    return removed


def _remove_unix(siem: str) -> None:
    try:
        existing = subprocess.check_output(["crontab", "-l"], stderr=subprocess.DEVNULL).decode()
    except subprocess.CalledProcessError:
        return
    lines = [l for l in existing.splitlines() if f"# solsoc-{siem}" not in l]
    subprocess.run(["crontab", "-"], input=("\n".join(lines) + "\n").encode())


def _remove_windows(siem: str) -> None:
    task_name = f"SolSOC-{siem}"
    subprocess.run(["schtasks", "/delete", "/tn", task_name, "/f"], capture_output=True)
    # Also try timed variants
    for suffix in ["0800", "2000", "1400", "1200", "0000"]:
        subprocess.run(
            ["schtasks", "/delete", "/tn", f"{task_name}-{suffix}", "/f"],
            capture_output=True,
        )


def list_schedules() -> list[dict]:
    """Return all active schedules."""
    return list(_load_schedules().values())

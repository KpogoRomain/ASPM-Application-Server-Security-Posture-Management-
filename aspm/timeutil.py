"""Time helpers: timezone, HH:MM start windows (may cross midnight)."""
from __future__ import annotations

from datetime import datetime, time, timezone, tzinfo
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


def get_tz(name: str) -> tzinfo:
    try:
        return ZoneInfo(name)
    except ZoneInfoNotFoundError:          # tzdata missing: fall back to UTC
        return timezone.utc


def parse_hhmm(text: str) -> time:
    h, m = str(text).strip().split(":")
    return time(int(h), int(m))


def parse_window(window: str) -> tuple[time, time]:
    a, b = window.split("-")
    return parse_hhmm(a), parse_hhmm(b)


def in_window(local_dt: datetime, window: str | None) -> bool:
    """True when local_dt falls in 'HH:MM-HH:MM'. No window = always. Handles 22:00-04:00."""
    if not window:
        return True
    start, end = parse_window(window)
    t = local_dt.time()
    if start == end:
        return True
    return start <= t < end if start < end else (t >= start or t < end)


def parse_iso(value: str) -> datetime:
    d = datetime.fromisoformat(value)
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)

"""Time on the wire: ISO-8601 UTC with a trailing Z (CONTRACTS-001 section 1).

The orchestrator stores '+00:00' strings (and sometimes naive ones, which it treats as UTC).
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional, Union

TimeLike = Union[str, datetime, None]


def parse_time(value: TimeLike) -> Optional[datetime]:
    """Aware UTC datetime, or None for None/empty. Naive values are taken as UTC.
    Raises ValueError for text that is not ISO-8601."""
    if value is None or value == "":
        return None
    if isinstance(value, str):
        text = value.strip()
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)
    elif isinstance(value, datetime):
        dt = value
    else:
        raise ValueError(f"not a time value: {type(value).__name__}")
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def to_z(value: TimeLike) -> Optional[str]:
    """'2026-12-05T10:00:00Z' (seconds precision), or None."""
    dt = parse_time(value)
    if dt is None:
        return None
    return dt.replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def to_z_lenient(value: TimeLike) -> Optional[str]:
    """Like to_z, but unparsable text becomes None instead of raising (cached/legacy values)."""
    try:
        return to_z(value)
    except ValueError:
        return None


def utc_now() -> datetime:
    return datetime.now(timezone.utc)

"""IF-1 addition (CHANGELOG 1.2.1): which user asked for which scan. WP5 calls record_scan_link()
right after it writes the scan request; the orchestrator's state.db has no user column."""
from __future__ import annotations

import re
from typing import Optional

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from .db import get_sessionmaker
from .models import ScanRequestLink, User

_SCAN_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def record_scan_link(scan_id: str, user_id: str, api_request_id: Optional[str]) -> None:
    """Idempotent for the same (scan_id, user_id). Raises ValueError for a malformed id, an unknown user,
    or a scan that is already linked to a different user (a link is never rewritten)."""
    if not isinstance(scan_id, str) or not _SCAN_ID.match(scan_id):
        raise ValueError("scan_id must be 1 to 64 characters of letters, digits, '_' or '-'")
    with get_sessionmaker()() as db:
        if db.get(User, user_id) is None:
            raise ValueError("unknown user_id")
        existing = db.scalar(select(ScanRequestLink).where(ScanRequestLink.scan_id == scan_id))
        if existing is not None:
            if existing.user_id != user_id:
                raise ValueError("scan is already linked to another user")
            return
        db.add(ScanRequestLink(scan_id=scan_id, user_id=user_id,
                               api_request_id=(api_request_id or None) and api_request_id[:64]))
        try:
            db.commit()
        except IntegrityError:                    # lost a race with the same insert
            db.rollback()
            again = db.scalar(select(ScanRequestLink).where(ScanRequestLink.scan_id == scan_id))
            if again is None or again.user_id != user_id:
                raise ValueError("scan is already linked to another user") from None


def get_scan_link_user(scan_id: str) -> Optional[str]:
    """The user id that requested this scan, or None."""
    with get_sessionmaker()() as db:
        return db.scalar(select(ScanRequestLink.user_id).where(ScanRequestLink.scan_id == scan_id))

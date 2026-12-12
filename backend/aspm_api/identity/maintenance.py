"""Scheduled maintenance for the identity database. Run by a timer (WP6), as the API's own user, with the same
environment as the API (ASPM_IDENTITY_DB_URL, ASPM_SECRET_KEY, ASPM_TOTP_ENCRYPTION_KEYS ...).

    python -m aspm_api.identity.maintenance flush          # every 5 minutes
    python -m aspm_api.identity.maintenance housekeeping   # once a day
    python -m aspm_api.identity.maintenance all            # both (the default)

flush         writes the ONE audit row per finished lockout window (CHANGELOG 1.2.2). Without a scheduled call a lockout
              that nobody touches again is audited only when somebody reads GET /audit or signs in.
housekeeping  deletes old login attempts (30 days) and sessions that expired a week ago or were revoked a month ago.

Old AUDIT rows are not touched here: see aspm_api.identity.audit_purge (needs the database owner role).
Prints counts only. Exit code 0 on success, 1 on failure, 2 on bad usage.
"""
from __future__ import annotations

import sys
from typing import Optional

from sqlalchemy.orm import Session

from . import lockout, runtime_settings, sessions


def flush(db: Session) -> int:
    return lockout.flush_blocked_summaries(db)


def housekeeping(db: Session) -> dict[str, int]:
    return {"login_attempts_deleted": lockout.purge_attempts(db, 30), "sessions_deleted": sessions.purge_dead_sessions(db)}


def main(argv: Optional[list[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    cmd = args[0] if args else "all"
    if cmd == "purge":
        print("audit purge is a separate command because it needs the database OWNER role:\n"
              "  python -m aspm_api.identity.audit_purge", file=sys.stderr)
        return 2
    if cmd not in ("flush", "housekeeping", "all"):
        print("usage: python -m aspm_api.identity.maintenance flush|housekeeping|all", file=sys.stderr)
        return 2
    from . import db as dbmod
    from .settings import get_settings
    try:
        dbmod.init_db(get_settings().database_url)
        with dbmod.get_sessionmaker()() as db:
            runtime_settings.apply_overrides(db)                  # the lockout window an administrator may have changed
            if cmd in ("flush", "all"):
                print(f"lockout summaries written: {flush(db)}")
            if cmd in ("housekeeping", "all"):
                done = housekeeping(db)
                print(f"login attempts deleted: {done['login_attempts_deleted']}; sessions deleted: {done['sessions_deleted']}")
    except Exception as exc:                                      # noqa: BLE001
        print(f"maintenance failed: {type(exc).__name__}", file=sys.stderr)
        return 1
    finally:
        dbmod.dispose_db()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

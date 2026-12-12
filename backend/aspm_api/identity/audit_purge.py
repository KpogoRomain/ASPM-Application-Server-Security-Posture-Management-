"""Remove audit rows older than the retention setting. NOT part of the API, NOT for the application role.

    python -m aspm_api.identity.audit_purge [--dry-run] [--batch 5000]

Run it with the database OWNER role (ASPM_IDENTITY_DB_URL pointing at the owner, exactly like the migrations), from a
scheduled job (WP6): for example once a day. It needs no secrets of the API (no ASPM_SECRET_KEY, no TOTP keys).

What it does
  * reads audit_retention_days from identity_settings (default 365; never below 90, the contract minimum);
  * deletes, in batches, the rows older than now - retention, through the gate of migration 0003
    (the database itself refuses any other delete, any younger row, and any role but the table owner);
  * writes ONE `audit.purge` audit row with the number of rows removed (also when it is 0).
Prints only counts and dates, never row contents.
"""
from __future__ import annotations

import argparse
import logging
import os
import sys
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import func, select, text
from sqlalchemy.engine import Engine

from ..security import audit_actions as A
from ..security.audit import AuditContext, audit_record, bound_context
from . import clock
from . import db as dbmod
from .models import AuditEvent, IdentitySetting, SystemFlag
from .runtime_settings import RETENTION_KEY

log = logging.getLogger("aspm_api.audit_purge")

DEFAULT_RETENTION_DAYS = 365
MIN_RETENTION_DAYS, MAX_RETENTION_DAYS = 90, 3650
SQLITE_FORMAT = "%Y-%m-%d %H:%M:%S.%f"          # how SQLAlchemy stores datetimes in SQLite (UTC)


@dataclass
class PurgeResult:
    retention_days: int
    cutoff: datetime
    deleted: int
    dry_run: bool


def retention_days(engine: Engine) -> int:
    with engine.connect() as conn:
        value = conn.execute(select(IdentitySetting.value).where(IdentitySetting.key == RETENTION_KEY)).scalar()
    if value is None:
        return DEFAULT_RETENTION_DAYS
    if isinstance(value, bool) or not isinstance(value, int):
        log.warning("audit_retention_days is not a whole number; using %s", DEFAULT_RETENTION_DAYS)
        return DEFAULT_RETENTION_DAYS
    return max(MIN_RETENTION_DAYS, min(MAX_RETENTION_DAYS, value))


def _delete_batch(engine: Engine, cutoff: datetime, batch: int) -> int:
    ids_q = (select(AuditEvent.id).where(AuditEvent.occurred_at < cutoff).order_by(AuditEvent.occurred_at).limit(batch))
    with engine.begin() as conn:                    # one transaction per batch; the gate lives and dies with it
        if engine.dialect.name == "postgresql":
            conn.execute(text("SELECT set_config('aspm.audit_purge', 'on', true), "
                              "set_config('aspm.audit_purge_cutoff', :c, true)"), {"c": cutoff.isoformat()})
            res = conn.execute(AuditEvent.__table__.delete().where(AuditEvent.id.in_(ids_q)))
        else:
            stamp = cutoff.astimezone(timezone.utc).strftime(SQLITE_FORMAT)
            conn.execute(SystemFlag.__table__.delete().where(SystemFlag.key == "audit_purge_cutoff"))
            conn.execute(SystemFlag.__table__.insert().values(key="audit_purge_cutoff", value=stamp, created_at=clock.now()))
            try:
                res = conn.execute(AuditEvent.__table__.delete().where(AuditEvent.id.in_(ids_q)))
            finally:
                conn.execute(SystemFlag.__table__.delete().where(SystemFlag.key == "audit_purge_cutoff"))
        return res.rowcount or 0


def purge(engine: Engine, *, dry_run: bool = False, batch: int = 5000, write_audit_row: bool = True) -> PurgeResult:
    days = retention_days(engine)
    cutoff = clock.now() - timedelta(days=days)
    if dry_run:
        with engine.connect() as conn:
            n = conn.execute(select(func.count()).select_from(AuditEvent).where(AuditEvent.occurred_at < cutoff)).scalar() or 0
        return PurgeResult(days, cutoff, int(n), True)
    total = 0
    while True:
        n = _delete_batch(engine, cutoff, batch)
        total += n
        if n < batch:
            break
    if write_audit_row:
        ctx = AuditContext(request_id="sys-purge-" + uuid.uuid4().hex[:12], actor_username="audit_purge")
        with bound_context(ctx):
            audit_record(A.AUDIT_PURGE, "audit", None, "success",
                         {"deleted": total, "retention_days": days, "older_than": cutoff.isoformat()})
    return PurgeResult(days, cutoff, total, False)


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m aspm_api.identity.audit_purge", description=__doc__.split("\n")[0])
    ap.add_argument("--dry-run", action="store_true", help="count the rows that would be removed; change nothing")
    ap.add_argument("--batch", type=int, default=5000, help="rows per transaction (default 5000)")
    args = ap.parse_args(sys.argv[1:] if argv is None else argv)
    if not 1 <= args.batch <= 100000:
        print("--batch must be between 1 and 100000", file=sys.stderr)
        return 2
    url = os.environ.get("ASPM_IDENTITY_DB_URL")
    if not url:
        print("ASPM_IDENTITY_DB_URL is not set (use the database OWNER role)", file=sys.stderr)
        return 2
    engine = dbmod.init_db(url)
    try:
        result = purge(engine, dry_run=args.dry_run, batch=args.batch)
    except Exception as exc:                                     # noqa: BLE001
        print(f"audit purge failed: {type(exc).__name__}. Is ASPM_IDENTITY_DB_URL the table-owner role? "
              f"The application role cannot delete audit rows.", file=sys.stderr)
        log.debug("purge failure detail", exc_info=exc)
        return 1
    finally:
        dbmod.dispose_db()
    verb = "would remove" if result.dry_run else "removed"
    print(f"audit purge: {verb} {result.deleted} rows older than {result.cutoff.date()} (retention {result.retention_days} days)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

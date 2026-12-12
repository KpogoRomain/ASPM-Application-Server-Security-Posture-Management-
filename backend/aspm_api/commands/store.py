"""SQL store for command runs: WP3's `command_runs` table (identity database), through its SQLAlchemy models.

Imported lazily by the app factory: this module needs sqlalchemy and the identity package, the rest of
`commands/` does not. Each call opens its own short session, so worker threads never share one.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from sqlalchemy import select, update

from ..identity.db import get_sessionmaker
from ..identity.models import CommandRun

ACTIVE = ("queued", "running")


def _row(r: CommandRun) -> dict[str, Any]:
    return {"id": r.id, "command_id": r.command_id, "user_id": r.user_id, "params": r.params, "status": r.status,
            "exit_code": r.exit_code, "output": r.output, "error": r.error, "request_id": r.request_id,
            "created_at": r.created_at, "started_at": r.started_at, "finished_at": r.finished_at}


class SqlCommandStore:
    def create(self, run_id: str, command_id: str, user_id: str, params: dict, request_id: Optional[str],
               now: datetime) -> None:
        with get_sessionmaker()() as db:
            db.add(CommandRun(id=run_id, command_id=command_id, user_id=user_id, params=params, status="queued",
                              request_id=(request_id or None) and request_id[:64], created_at=now))
            db.commit()

    def active_run(self, command_ids: list[str]) -> Optional[str]:
        with get_sessionmaker()() as db:
            return db.scalars(select(CommandRun.id).where(CommandRun.command_id.in_(command_ids),
                                                          CommandRun.status.in_(ACTIVE)).limit(1)).first()

    def mark_running(self, run_id: str, now: datetime) -> None:
        with get_sessionmaker()() as db:
            db.execute(update(CommandRun).where(CommandRun.id == run_id).values(status="running", started_at=now))
            db.commit()

    def finish(self, run_id: str, *, status: str, exit_code: Optional[int], output: str, error: Optional[str],
               now: datetime) -> None:
        with get_sessionmaker()() as db:
            db.execute(update(CommandRun).where(CommandRun.id == run_id).values(
                status=status, exit_code=exit_code, output=output, error=(error or None) and error[:500],
                finished_at=now))
            db.commit()

    def get(self, run_id: str) -> Optional[dict[str, Any]]:
        with get_sessionmaker()() as db:
            r = db.get(CommandRun, run_id)
            return None if r is None else _row(r)

    def recover_stale(self, now: datetime, message: str) -> int:
        with get_sessionmaker()() as db:
            res = db.execute(update(CommandRun).where(CommandRun.status.in_(ACTIVE)).values(
                status="failed", error=message[:500], finished_at=now))
            db.commit()
            return int(res.rowcount or 0)

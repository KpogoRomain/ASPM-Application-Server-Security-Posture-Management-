"""Concurrency gate (decision D14), shared by manual runs and the scheduler.

State lives in the runs table, so it also works across processes. Checking and
claiming happen in ONE immediate transaction to avoid two processes both
passing the check.
"""
from __future__ import annotations

import sqlite3
from typing import Optional

from .models import Settings
from .state import insert_run, now_iso, recover_stale, running_rows

STALE_HOURS = 12


class GateError(Exception):
    pass


def refusal_reason(conn: sqlite3.Connection, settings: Settings, tool: str) -> Optional[str]:
    rows = running_rows(conn)
    c = settings.concurrency
    if len(rows) >= c.global_:
        return f"global concurrency limit reached ({len(rows)}/{c.global_} jobs running)"
    limit = c.per_tool.get(tool)
    same = [r for r in rows if r["tool"] == tool]
    if limit is not None and len(same) >= limit:
        return f"{tool} limit reached ({len(same)}/{limit} running)"
    for group in c.exclusive:
        if tool in group:
            other = next((r["tool"] for r in rows if r["tool"] in group and r["tool"] != tool), None)
            if other:
                return f"{tool} cannot run while {other} is running"
    return None


def claim_run(conn: sqlite3.Connection, settings: Settings, tool: str,
              force: bool = False, **fields) -> int:
    """Atomically check the gate and insert a 'running' row. Raises GateError."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        recover_stale(conn, STALE_HOURS, commit=False)
        if not force:
            reason = refusal_reason(conn, settings, tool)
            if reason:
                conn.rollback()
                raise GateError(reason)
        run_id = insert_run(conn, commit=False, tool=tool, status="running",
                            started=now_iso(), **fields)
        conn.commit()
        return run_id
    except GateError:
        raise
    except Exception:
        conn.rollback()
        raise

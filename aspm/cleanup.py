"""Retention: delete raw outputs older than N days and prune old run history.

Containers write files as root. Deleting normally is tried first; if that is refused,
a throw-away container removes the folder (runner.purge_dir)."""
from __future__ import annotations

import shutil
from datetime import datetime
from pathlib import Path
from typing import Optional

from .models import Settings
from .state import connect, prune_runs


def _dir_size(path: Path) -> int:
    total = 0
    for p in path.rglob("*"):
        try:
            if p.is_file():
                total += p.stat().st_size
        except OSError:
            pass
    return total


def purge_old_runs(settings: Settings, runner=None, now: Optional[datetime] = None,
                   dry_run: bool = False) -> dict:
    now = now or datetime.now()
    keep_days = int(settings.retention.get("raw_outputs_days", 14))
    runs_dir = settings.data_dir / "runs"
    result = {"removed": [], "failed": [], "kept": 0, "bytes": 0, "history_rows": 0}
    if runs_dir.is_dir():
        for d in sorted(runs_dir.iterdir()):
            try:
                day = datetime.strptime(d.name, "%Y%m%d")
            except ValueError:
                continue                                   # not one of our date folders
            if (now.date() - day.date()).days <= keep_days:
                result["kept"] += 1
                continue
            result["bytes"] += _dir_size(d)
            if dry_run:
                result["removed"].append(d.name)
                continue
            try:
                shutil.rmtree(d)
            except OSError:
                if runner is not None:
                    runner.purge_dir(d)
            if d.exists():
                result["failed"].append(d.name)
            else:
                result["removed"].append(d.name)
    if not dry_run:
        conn = connect(settings.state_db)
        try:
            result["history_rows"] = prune_runs(conn, int(settings.retention.get("run_history_days", 180)))
        finally:
            conn.close()
    return result

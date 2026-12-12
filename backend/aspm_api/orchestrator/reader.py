"""OrchestratorReader: the one read-only door from the API to the orchestrator.

It imports the `aspm` package as a library for READ work only (config types, assets.json,
manifests, expand_jobs/evaluate, job_history). It never calls execute_job, never opens state.db for
writing, never loads secrets, and never runs the orchestrator's migration.
"""
from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Optional

from ..timeutil import to_z, utc_now
from . import runs as runs_mod
from .mapping import (asset_authorization, next_scan_for_asset, to_api_asset, to_api_schedule_entry)
from .runs import StateDbUnavailable

log = logging.getLogger("aspm_api.orchestrator")


class AssetCacheUnavailable(Exception):
    """data/assets.json is missing or unreadable. The message is safe to show."""


class OrchestratorReader:
    def __init__(self, orch_settings, *, clock: Optional[Callable[[], datetime]] = None):
        self.settings = orch_settings                 # aspm.models.Settings (read-only use)
        self.clock = clock or utc_now
        self._lock = threading.Lock()
        self._assets: tuple[Any, tuple[str, list]] = (None, ("", []))      # (file signature, (generated_at, assets))
        self._manifests: tuple[Any, tuple[dict, dict]] = (None, ({}, {}))  # (dir signature, (manifests, errors))

    # ------------------------------------------------------------ basics
    @property
    def timezone(self) -> str:
        return self.settings.scheduler.timezone

    def state(self):
        """Context manager: a read-only connection to state.db (raises StateDbUnavailable)."""
        return runs_mod.state_ro(self.settings.state_db)

    # ------------------------------------------------------------ assets cache
    def asset_cache(self) -> tuple[str, list]:
        """(generated_at, [aspm.models.Asset]) from data/assets.json, re-read when the file changes."""
        from aspm.assets import read_assets_json
        path: Path = self.settings.assets_file
        try:
            st = path.stat()
        except OSError:
            raise AssetCacheUnavailable("the asset cache has not been created yet "
                                        "(the ASPM daemon builds it from DefectDojo)") from None
        sig = (st.st_mtime_ns, st.st_size)
        with self._lock:
            if self._assets[0] == sig:
                return self._assets[1]
        try:
            loaded = read_assets_json(path)
        except Exception as e:                       # corrupt / half-migrated file
            log.error("assets.json unreadable: %s", type(e).__name__)
            raise AssetCacheUnavailable("the asset cache could not be read") from None
        with self._lock:
            self._assets = (sig, loaded)
        return loaded

    def manifests(self) -> tuple[dict, dict]:
        """(manifests by tool name, load errors by file name) from tools/*.yml."""
        from aspm.manifests import load_manifests
        d: Path = self.settings.tools_dir
        try:
            sig = tuple(sorted((p.name, p.stat().st_mtime_ns) for p in d.glob("*.yml")))
        except OSError:
            sig = None
        with self._lock:
            if sig is not None and self._manifests[0] == sig:
                return self._manifests[1]
        loaded = load_manifests(d)
        with self._lock:
            self._manifests = (sig, loaded)
        return loaded

    # ------------------------------------------------------------ schedule
    def _decisions(self, conn, assets: list) -> list:
        from aspm.scheduler import evaluate, expand_jobs
        from aspm.state import job_history
        manifests, _ = self.manifests()
        jobs, warnings = expand_jobs(assets, manifests)
        for w in warnings:
            log.debug("schedule: %s", w)
        now = self.clock()
        return [evaluate(j, job_history(conn, *j.key), now, self.settings) for j in jobs]

    def schedule(self, *, asset: Optional[str] = None, tool: Optional[str] = None,
                 decision: Optional[str] = None) -> list[dict[str, Any]]:
        """Schedule entries (CONTRACTS-001 5.6), derived exactly like the daemon derives them.
        `decision` is the schedule rule (run | wait | skip); the concurrency gate is not applied."""
        _, assets = self.asset_cache()
        with self.state() as conn:
            decisions = self._decisions(conn, assets)
        now = self.clock()
        entries = [to_api_schedule_entry(d, now=now) for d in decisions]
        return [e for e in entries
                if (asset is None or e["asset_id"] == asset) and (tool is None or e["tool"] == tool)
                and (decision is None or e["decision"] == decision)]

    # ------------------------------------------------------------ assets
    def snapshot(self) -> dict[str, Any]:
        """One consistent read for assets, schedule entries and their dates.

        {"assets": [...contract dicts...], "entries": [...schedule entries...],
         "synced_at": str, "state_db": None | reason}

        Raises AssetCacheUnavailable if there is no asset cache. If state.db is unavailable the assets are
        still returned, with last_scan_at/next_scan_at null, no entries, and "state_db" set to the reason:
        one missing source never blanks the other (CONTRACTS-001 section 1).
        """
        generated_at, assets = self.asset_cache()
        out: dict[str, Any] = {"assets": [], "entries": [], "synced_at": generated_at, "state_db": None}
        last_by_asset: dict[str, str] = {}
        entries_by_asset: dict[str, list] = {}
        try:
            with self.state() as conn:
                last_by_asset = runs_mod.last_success_by_asset(conn)
                now = self.clock()
                for d in self._decisions(conn, assets):
                    entry = to_api_schedule_entry(d, now=now)
                    entries_by_asset.setdefault(entry["asset_id"], []).append(entry)
                    out["entries"].append(entry)
        except StateDbUnavailable as e:
            out["state_db"] = str(e)
            out["entries"] = []
            entries_by_asset = {}
        out["assets"] = [to_api_asset(a, last_scan_at=last_by_asset.get(a.name),
                                      next_scan_at=next_scan_for_asset(entries_by_asset.get(a.name, [])),
                                      synced_at=generated_at) for a in assets]
        return out

    def assets(self) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        """(assets as contract dicts with last/next scan, {"synced_at", "state_db"})."""
        snap = self.snapshot()
        return snap["assets"], {"synced_at": snap["synced_at"], "state_db": snap["state_db"]}

    def has_asset(self, name: str) -> bool:
        """Cheap existence check on the asset cache (raises AssetCacheUnavailable)."""
        _, assets = self.asset_cache()
        return any(a.name == name for a in assets)

    def asset(self, name: str) -> Optional[tuple[dict[str, Any], dict[str, Any]]]:
        items, info = self.assets()
        found = next((a for a in items if a["id"] == name), None)
        return (found, info) if found else None

    def authorization(self, name: str) -> Optional[dict[str, str]]:
        """The asset's written scan authorization {ref, expires}, or None (for WP5's validation)."""
        _, assets = self.asset_cache()
        a = next((x for x in assets if x.name == name), None)
        return asset_authorization(a) if a else None

    # ------------------------------------------------------------ runs
    def runs(self, **kw) -> tuple[list[dict[str, Any]], int]:
        with self.state() as conn:
            return runs_mod.list_runs(conn, **kw)

    def scan_by_run_id(self, run_id: int):
        with self.state() as conn:
            return runs_mod.get_scan_by_run_id(conn, run_id)

    def scan_by_request_id(self, request_id: int):
        with self.state() as conn:
            return runs_mod.get_scan_by_request_id(conn, request_id)

    # ------------------------------------------------------------ dashboard and info helpers
    def scan_counts(self, days: int = 7) -> dict[str, int]:
        """{completed, failed, running} over the last `days` days (raises StateDbUnavailable)."""
        since = self.clock() - timedelta(days=days)
        with self.state() as conn:
            return runs_mod.scan_counts(conn, since)

    def state_db_health(self) -> dict[str, Any]:
        """IntegrationHealth entry for state.db (CONTRACTS-001 5.7): a real read-only probe."""
        started = time.monotonic()
        try:
            with self.state() as conn:
                conn.execute("SELECT 1").fetchone()
            status, detail = "ok", "state.db is readable"
        except StateDbUnavailable as e:
            status, detail = "fail", str(e)
        return {"id": "state_db", "status": status, "detail": detail,
                "checked_at": to_z(self.clock()), "latency_ms": int((time.monotonic() - started) * 1000)}

    def schema_version(self):
        """state.db PRAGMA user_version (int) or None."""
        return runs_mod.schema_version(self.settings.state_db)

    # ------------------------------------------------------------ reports
    @property
    def reports_dir(self) -> Path:
        return Path(self.settings.data_dir) / "reports"

    def report_targets(self, period, lang, as_of, html_only: bool) -> list[str]:
        """File names `report generate` would write, using the orchestrator's own period, language and naming rules.
        period/lang None mean the CLI defaults; as_of None means today (UTC)."""
        from aspm.report_job import default_period_kind, pick_langs
        from aspm.report_metrics import make_period
        from aspm.report_render import basename
        day = as_of or self.clock().date()
        kind = period or default_period_kind(self.settings)
        stem = basename(make_period(kind, day), day)
        ext = "html" if html_only else "pdf"
        return [f"{stem}-{code}.{ext}" for code in pick_langs(lang or "both", self.settings)]

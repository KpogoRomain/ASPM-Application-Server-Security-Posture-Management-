"""Scheduler daemon: decides what is due, starts jobs within the concurrency limits,
runs the daily system jobs (assets sync, enrichment, cleanup) and the health alerts.

Design notes
 - Stateless between restarts: everything is derived from data/state.db (runs table).
 - A job = (asset, tool, profile, target). Due = last success + cadence has passed.
 - A missed period never causes catch-up bursts: after ONE successful run the next one
   is due a full cadence later.
 - Failures: retry after 10 min, then 30 min, then hourly; alert after 3 in a row.
 - Order of due jobs: most overdue first, ties broken by a stable hash. Together with the
   concurrency gate this spreads first runs out ("stagger").
"""
from __future__ import annotations

import hashlib
import logging
import shutil
import threading
import time as _time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

from .assets import read_assets_json
from .cleanup import purge_old_runs
from .config import Secrets, parse_duration
from .dojo import DojoClient, DojoError
from .dtrack import DTrackClient, DTrackError
from .enrich import Enricher, sync_severity_enabled
from .report_schedule import report_job_due
from .feeds import FeedError, feed_ages, load_feeds, refresh_feeds
from .gate import GateError, refusal_reason
from .manifests import load_manifests
from .models import Asset, Manifest, Settings
from .notify import Notifier
from .pipeline import execute_job
from .render import RenderError, targets_for
from .scan_requests import (RequestRejected, expire_requests, get_request, link_run, mark_claimed,
                            pending_requests, reject_request, set_queued, validate_scan_request)
from .runner_docker import DockerRunner
from .state import (connect, get_system_job, job_history, last_error, recover_stale,
                    running_rows, set_system_job)
from .sync import sync_assets
from .timeutil import get_tz, in_window, parse_hhmm, parse_iso

log = logging.getLogger("aspm.scheduler")
BACKOFF_S = (600, 1800, 3600)          # after 1st, 2nd, 3rd+ consecutive failure
ALERT_AFTER_FAILURES = 3
STALE_FACTOR = 2                        # no success for 2x cadence => coverage alert
DISK_ALERT_PCT = 85


# ------------------------------------------------------------------ jobs
@dataclass(eq=False)
class Job:
    asset: Asset
    manifest: Manifest
    profile: str
    target: str
    env: str
    every: str
    every_s: int

    @property
    def tool(self) -> str:
        return self.manifest.name

    @property
    def key(self) -> tuple:
        return (self.asset.name, self.tool, self.profile, self.target)

    @property
    def label(self) -> str:
        return f"{self.asset.name}/{self.tool}/{self.profile}/{self.target}"


@dataclass
class Decision:
    job: Job
    action: str                      # run | wait | skip
    reason: str
    due_since: Optional[datetime] = None
    hist: dict = field(default_factory=dict)


def expand_jobs(assets: list[Asset], manifests: dict[str, Manifest]) -> tuple[list[Job], list[str]]:
    jobs, warnings = [], []
    for a in assets:
        if a.errors:
            continue                                      # invalid assets are skipped (and alerted)
        for e in a.schedule:
            m = manifests.get(e.tool)
            if not m or e.profile not in m.profiles:
                warnings.append(f"{a.name}: no manifest/profile for {e.tool}/{e.profile}")
                continue
            try:
                for t in targets_for(a, m.profiles[e.profile], None, e.target):
                    jobs.append(Job(a, m, e.profile, t, e.env, e.every, parse_duration(e.every)))
            except (RenderError, ValueError) as ex:
                warnings.append(f"{a.name}/{e.tool}: {ex}")
    return jobs, warnings


def backoff_seconds(failures: int) -> int:
    return BACKOFF_S[min(failures, len(BACKOFF_S)) - 1] if failures > 0 else 0


def evaluate(job: Job, hist: dict, now: datetime, settings: Settings) -> Decision:
    if job.manifest.runner not in ("docker", "http_pull", "gmp"):
        return Decision(job, "skip", f"runner {job.manifest.runner!r} not implemented yet", None, hist)
    if hist["running"]:
        return Decision(job, "wait", "already running", None, hist)
    due_since = None
    if hist["last_success"]:
        due_since = hist["last_success"] + timedelta(seconds=job.every_s)
        if due_since > now:
            return Decision(job, "wait", f"not due until {due_since.isoformat(timespec='minutes')}",
                            due_since, hist)
    cf = hist["consecutive_failures"]
    if cf > 0 and hist["last_finish"]:
        ready = hist["last_finish"] + timedelta(seconds=backoff_seconds(cf))
        if ready > now:
            return Decision(job, "wait", f"retry cooldown after {cf} failure(s) until "
                                         f"{ready.isoformat(timespec='minutes')}", due_since, hist)
    tz = get_tz(settings.scheduler.timezone)
    if not in_window(now.astimezone(tz), job.manifest.window):
        return Decision(job, "wait", f"outside start window {job.manifest.window}", due_since, hist)
    reason = "never run" if due_since is None else f"due since {due_since.isoformat(timespec='minutes')}"
    return Decision(job, "run", reason, due_since, hist)


def _order_key(d: Decision):
    since = d.due_since or datetime.min.replace(tzinfo=timezone.utc)     # never run = most overdue
    stable = hashlib.md5("|".join(d.job.key).encode()).hexdigest()
    return (since, stable)


# -------------------------------------------------------------- services
class Services:
    """Everything with side effects outside the scheduler logic (replaced by fakes in tests)."""

    def __init__(self, settings: Settings, runner=None, secrets: Optional[Secrets] = None,
                 notifier: Optional[Notifier] = None):
        self.settings = settings
        self.runner = runner or DockerRunner()
        self.secrets = secrets or Secrets(settings.secrets_file)
        self.notifier = notifier or Notifier(settings)

    def dojo(self) -> DojoClient:
        return DojoClient.from_settings(self.settings)

    def dtrack(self):
        try:
            return DTrackClient.from_settings(self.settings)
        except DTrackError:
            return None

    def enricher(self, conn, dojo):
        try:
            return Enricher(dojo, load_feeds(self.settings), conn, sync_severity_enabled(self.settings))
        except FeedError:
            return None

    def sync_assets(self, conn):
        return sync_assets(self.settings, conn, self.dojo())

    def run_enrichment(self, conn, assets) -> str:
        try:
            refresh_feeds(self.settings, conn)
        except FeedError as e:
            log.warning("feed refresh failed, using cache: %s", e)
        feeds = load_feeds(self.settings)
        st = Enricher(self.dojo(), feeds, conn, sync_severity_enabled(self.settings)).run_all(assets)
        return st.summary()

    def run_report(self, conn) -> str:
        from .report_schedule import run_scheduled_report
        return run_scheduled_report(self.settings, conn, dtrack=self.dtrack())

    def purge(self, now=None) -> dict:
        return purge_old_runs(self.settings, self.runner, now)

    def disk_percent(self) -> float:
        d = shutil.disk_usage(self.settings.data_dir)
        return d.used / d.total * 100


# -------------------------------------------------------------- scheduler
class Scheduler:
    def __init__(self, settings: Settings, services: Services,
                 clock: Optional[Callable[[], datetime]] = None, inline: bool = False):
        self.settings, self.svc = settings, services
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.inline = inline
        self.conn = connect(settings.state_db)
        self.pool = None if inline else ThreadPoolExecutor(
            max_workers=max(1, settings.concurrency.global_) + 2, thread_name_prefix="aspm")
        self._inflight: set = set()
        self._lock = threading.Lock()
        self._assets_cache: tuple = (None, [])          # (file mtime, assets) for request validation
        self.manifests, errs = load_manifests(settings.tools_dir)
        for f, e in errs.items():
            log.error("manifest %s invalid: %s", f, e)

    # -------------------------------------------------------------- tick
    def tick(self) -> dict:
        now = self.clock()
        recover_stale(self.conn)
        summary = {"started": [], "system": [], "waiting": 0, "skipped": 0}
        assets = self._ensure_assets(now, summary)
        jobs, warns = expand_jobs(assets, self.manifests)
        for w in warns:
            log.warning("schedule: %s", w)
        decisions = [evaluate(j, job_history(self.conn, *j.key), now, self.settings) for j in jobs]
        summary["waiting"] = sum(d.action == "wait" for d in decisions)
        summary["skipped"] = sum(d.action == "skip" for d in decisions)

        runnable = sorted((d for d in decisions if d.action == "run"), key=_order_key)
        slots = self.settings.concurrency.global_ - len(running_rows(self.conn))
        for d in runnable:
            if slots <= 0:
                break
            with self._lock:
                if d.job.key in self._inflight:
                    continue
            reason = refusal_reason(self.conn, self.settings, d.job.tool)
            if reason:
                log.info("not starting %s: %s", d.job.label, reason)
                continue
            self._submit(("job",) + d.job.key, self._run_job, d.job, d.hist["consecutive_failures"])
            self._wait_claimed(d.job)
            summary["started"].append(d.job.key)
            slots -= 1

        self._system_jobs(now, assets, decisions, summary)
        return summary

    # ------------------------------------------------------------ assets
    def _ensure_assets(self, now: datetime, summary: dict) -> list[Asset]:
        path = self.settings.assets_file
        stale = True
        if path.exists():
            try:
                generated, assets = read_assets_json(path)
                age = (now - parse_iso(generated)).total_seconds()
                stale = age >= parse_duration(self.settings.scheduler.assets_sync)
            except Exception as e:
                log.error("assets.json unreadable: %s", e)
        if stale:
            try:
                assets = self.svc.sync_assets(self.conn)
                summary["system"].append("assets_sync")
            except Exception as e:
                log.error("asset sync failed (using the last assets.json): %s", e)
                self.svc.notifier.send("dojo-unreachable", "DefectDojo unreachable or token invalid",
                                       f"Asset sync failed: {e}\nScheduling continues with the last "
                                       f"known assets (if any).")
                if not path.exists():
                    return []
                _, assets = read_assets_json(path)
        return assets

    # ----------------------------------------------------------- running
    def _submit(self, key: tuple, fn, *args) -> None:
        with self._lock:
            self._inflight.add(key)

        def wrapper():
            try:
                fn(*args)
            except Exception:
                log.exception("task %s crashed", key)
            finally:
                with self._lock:
                    self._inflight.discard(key)

        if self.inline:
            wrapper()
        else:
            self.pool.submit(wrapper)

    def _wait_claimed(self, job: Job, timeout: float = 10.0) -> None:
        """So the next gate check sees this job's running row (threads start asynchronously)."""
        if self.inline:
            return
        end = _time.monotonic() + timeout
        while _time.monotonic() < end:
            if any((r["asset"], r["tool"], r["profile"], r["target"]) == job.key
                   for r in running_rows(self.conn)):
                return
            with self._lock:
                if ("job",) + job.key not in self._inflight:
                    return                                   # finished or refused already
            _time.sleep(0.05)

    def _run_job(self, job: Job, failures: int) -> None:
        conn = connect(self.settings.state_db)
        try:
            try:
                dojo = self.svc.dojo()
            except DojoError as e:
                self.svc.notifier.send("dojo-unreachable", "DefectDojo token/config problem", str(e))
                return
            dtrack = self.svc.dtrack()
            enricher = self.svc.enricher(conn, dojo)
            log.info("starting %s (%s)", job.label, "retry" if failures else "scheduled")
            res = execute_job(settings=self.settings, conn=conn, secrets=self.svc.secrets,
                              asset=job.asset, manifest=job.manifest, profile_name=job.profile,
                              target=job.target, runner=self.svc.runner, dojo=dojo,
                              attempt=failures + 1, enricher=enricher, dtrack=dtrack,
                              trigger="scheduler")
            log.info("finished %s: %s%s", job.label, res.status, f" ({res.error})" if res.error else "")
        except GateError as e:
            log.info("gate refused %s: %s", job.label, e)
        except RenderError as e:
            self.svc.notifier.send(f"render:{job.label}", f"Configuration error for {job.label}", str(e))
        finally:
            conn.close()

    # ------------------------------------------------- scan requests (web API)
    def _request_assets(self):
        """Assets for validating requests, re-read only when assets.json changed. None = unreadable."""
        path = self.settings.assets_file
        try:
            mtime = path.stat().st_mtime
            if self._assets_cache[0] != mtime:
                _, assets = read_assets_json(path)
                self._assets_cache = (mtime, assets)
            return self._assets_cache[1]
        except Exception as e:
            log.error("assets.json unreadable, scan requests wait: %s", e)
            return None

    def poll_requests(self) -> dict:
        """Start scan requests written by the web API. The API never runs scans itself: it stores a
        request, and this method (the daemon is the only executor) re-validates it, asks the
        concurrency gate, and runs it through the normal pipeline. Never uses --force."""
        now = self.clock()
        out = {"started": [], "queued": 0, "rejected": 0, "expired": 0}
        out["expired"] = expire_requests(self.conn, parse_duration(self.settings.scheduler.request_expiry), now)
        pending = pending_requests(self.conn)
        if not pending:
            return out
        assets = self._request_assets()
        if assets is None:
            return out
        for req in pending:
            try:
                v = validate_scan_request(assets, self.manifests, asset=req["asset"], tool=req["tool"],
                                          profile=req["profile"], target=req["target"], today=now.date())
            except RequestRejected as e:
                reject_request(self.conn, req["id"], e.code, e.message)
                out["rejected"] += 1
                continue
            if job_history(self.conn, *v.key)["running"]:
                set_queued(self.conn, req["id"], "the same scan is already running")
                out["queued"] += 1
                continue
            reason = refusal_reason(self.conn, self.settings, v.manifest.name)
            if reason:
                set_queued(self.conn, req["id"], reason)
                out["queued"] += 1
                continue
            if not mark_claimed(self.conn, req["id"]):
                continue
            self._submit(("req", req["id"]), self._run_request, req["id"], v)
            self._wait_running(v.key, ("req", req["id"]))
            out["started"].append(req["id"])
        return out

    def _wait_running(self, job_key: tuple, inflight_key: tuple, timeout: float = 10.0) -> None:
        """So the next gate check sees this scan's running row (threads start asynchronously)."""
        if self.inline:
            return
        end = _time.monotonic() + timeout
        while _time.monotonic() < end:
            if any((r["asset"], r["tool"], r["profile"], r["target"]) == job_key for r in running_rows(self.conn)):
                return
            with self._lock:
                if inflight_key not in self._inflight:
                    return
            _time.sleep(0.05)

    def _run_request(self, req_id: int, v) -> None:
        conn = connect(self.settings.state_db)
        try:
            try:
                dojo = self.svc.dojo()
            except DojoError as e:
                self.svc.notifier.send("dojo-unreachable", "DefectDojo token/config problem", str(e))
                set_queued(conn, req_id, f"DefectDojo unavailable: {e}")
                return
            dtrack = self.svc.dtrack()
            enricher = self.svc.enricher(conn, dojo)
            log.info("starting requested scan req-%s: %s/%s/%s/%s", req_id, *v.key)
            res = execute_job(settings=self.settings, conn=conn, secrets=self.svc.secrets,
                              asset=v.asset, manifest=v.manifest, profile_name=v.profile,
                              target=v.target, runner=self.svc.runner, dojo=dojo, attempt=1,
                              enricher=enricher, dtrack=dtrack, trigger="api", request_id=req_id,
                              on_claim=lambda rid: link_run(conn, req_id, rid))
            link_run(conn, req_id, res.run_id)
            log.info("finished req-%s: %s%s", req_id, res.status, f" ({res.error})" if res.error else "")
        except GateError as e:                 # another scan took the slot first: wait for the next poll
            log.info("gate refused req-%s: %s", req_id, e)
            set_queued(conn, req_id, str(e))
        except RenderError as e:
            self.svc.notifier.send(f"render:req-{req_id}", f"Configuration error for req-{req_id}", str(e))
            reject_request(conn, req_id, "RENDER_ERROR", str(e))
        except Exception as e:
            log.exception("requested scan req-%s crashed", req_id)
            row = get_request(conn, req_id)
            if row is not None and row["run_id"] is None:    # no run exists: close the request
                reject_request(conn, req_id, "UNEXPECTED", f"unexpected {type(e).__name__}: {e}")
        finally:
            conn.close()

    # -------------------------------------------------------- system jobs
    def _daily_due(self, name: str, at: str, now: datetime) -> bool:
        tz = get_tz(self.settings.scheduler.timezone)
        local = now.astimezone(tz)
        if local.time() < parse_hhmm(at):
            return False
        row = get_system_job(self.conn, name)
        if row and row["last_success"] and parse_iso(row["last_success"]).astimezone(tz).date() == local.date():
            return False
        if row and row["last_attempt"] and now - parse_iso(row["last_attempt"]) < timedelta(hours=1):
            return False
        return True

    def _system(self, name: str, fn) -> None:
        def task():
            conn = connect(self.settings.state_db)
            try:
                try:
                    out = fn(conn)
                    set_system_job(conn, name, True)
                    log.info("system job %s ok%s", name, f": {out}" if out else "")
                except Exception as e:
                    set_system_job(conn, name, False, str(e))
                    log.error("system job %s failed: %s", name, e)
                    self.svc.notifier.send(f"system:{name}", f"Scheduled task '{name}' failed", str(e))
            finally:
                conn.close()
        self._submit(("system", name), task)

    def _system_jobs(self, now: datetime, assets: list[Asset], decisions: list[Decision],
                     summary: dict) -> None:
        with self._lock:
            busy = set(self._inflight)
        if ("system", "enrichment") not in busy and \
                self._daily_due("enrichment", self.settings.enrichment.get("run_at", "06:00"), now):
            self._system("enrichment", lambda c: self.svc.run_enrichment(c, assets))
            summary["system"].append("enrichment")
        if ("system", "cleanup") not in busy and \
                self._daily_due("cleanup", self.settings.scheduler.cleanup_at, now):
            self._system("cleanup", lambda c: str(self.svc.purge()))
            summary["system"].append("cleanup")
        if ("system", "report") not in busy and report_job_due(self.conn, self.settings, now):
            self._system("report", lambda c: self.svc.run_report(c))
            summary["system"].append("report")
        row = get_system_job(self.conn, "health")
        every = parse_duration(self.settings.scheduler.health_every)
        if not row or not row["last_attempt"] or (now - parse_iso(row["last_attempt"])).total_seconds() >= every:
            set_system_job(self.conn, "health", True)
            self._health(now, assets, decisions)
            summary["system"].append("health")

    # ------------------------------------------------------------- health
    def _health(self, now: datetime, assets: list[Asset], decisions: list[Decision]) -> None:
        n = self.svc.notifier
        for d in decisions:
            j, h = d.job, d.hist
            if h["consecutive_failures"] >= ALERT_AFTER_FAILURES:
                err = last_error(self.conn, *j.key) or "unknown"
                n.send(f"jobfail:{j.label}", f"{j.tool} failed {h['consecutive_failures']} times for {j.asset.name}",
                       f"Job: {j.label}\nConsecutive failures: {h['consecutive_failures']}\n"
                       f"Last error: {err}\nDetails: aspm runs list --asset {j.asset.name}")
            elif h["last_success"] and (now - h["last_success"]).total_seconds() > STALE_FACTOR * j.every_s:
                n.send(f"stale:{j.label}", f"No recent {j.tool} scan for {j.asset.name}",
                       f"Job {j.label} has not succeeded since {h['last_success'].isoformat(timespec='minutes')} "
                       f"(cadence {j.every}). Coverage is stale.")
        for a in assets:
            if a.errors:
                sig = hashlib.md5("|".join(a.errors).encode()).hexdigest()[:8]
                n.send(f"asset-errors:{a.name}:{sig}", f"Asset {a.name} has configuration errors",
                       "It is skipped by the scheduler until fixed in DefectDojo:\n- " + "\n- ".join(a.errors))
        ages = feed_ages(self.conn)
        if ages and max(ages.values()) > 72:
            n.send("feeds-stale", "EPSS/KEV feeds are older than 3 days",
                   f"Oldest feed is {max(ages.values()):.0f} hours old. Run: aspm enrich refresh")
        try:
            pct = self.svc.disk_percent()
            if pct > DISK_ALERT_PCT:
                n.send("disk", f"Data volume {pct:.0f}% full", "Run: aspm cleanup (and check Docker images).")
        except OSError:
            pass

    # ----------------------------------------------------------- control
    def run_forever(self, stop: threading.Event) -> None:
        tick_s = parse_duration(self.settings.scheduler.tick)
        # A scan runs inside THIS process. At daemon start no scan can be running, so every row still 'running' was
        # orphaned by a reboot, power cut or restart: free its concurrency slot now instead of after 12 hours.
        orphaned = recover_stale(self.conn, older_than_hours=0)
        if orphaned:
            log.warning("startup: %d run(s) interrupted by the previous shutdown marked failed; they will be retried", orphaned)
        log.info("scheduler started (tick %s, timezone %s)", self.settings.scheduler.tick,
                 self.settings.scheduler.timezone)
        poll_s = max(1, int(self.settings.scheduler.request_poll_seconds))
        next_tick = 0.0                                  # the first tick runs at once, as before
        while not stop.is_set():
            if _time.monotonic() >= next_tick:
                try:
                    s = self.tick()
                    if s["started"] or s["system"]:
                        log.info("tick: started=%d system=%s waiting=%d", len(s["started"]), s["system"], s["waiting"])
                except Exception:
                    log.exception("tick failed")
                next_tick = _time.monotonic() + tick_s
            try:                                         # scan requests from the web API
                r = self.poll_requests()
                if r["started"] or r["rejected"] or r["expired"]:
                    log.info("requests: started=%s queued=%d rejected=%d expired=%d",
                             r["started"], r["queued"], r["rejected"], r["expired"])
            except Exception:
                log.exception("request poll failed")
            stop.wait(min(poll_s, max(0.0, next_tick - _time.monotonic())) or poll_s)
        self.close(wait_s=parse_duration(self.settings.scheduler.shutdown_wait))

    def wait_idle(self, timeout: Optional[float] = None) -> bool:
        """Block until no job/system task started by this scheduler is still running."""
        end = None if timeout is None else _time.monotonic() + timeout
        while True:
            with self._lock:
                if not self._inflight:
                    return True
            if end is not None and _time.monotonic() > end:
                return False
            _time.sleep(0.05)

    def close(self, wait_s: Optional[float] = None) -> None:
        """Shut down: stop accepting work and wait (up to wait_s; None = forever) for running jobs."""
        if self.pool is None:
            return
        self.pool.shutdown(wait=False)
        if not self.wait_idle(wait_s):
            with self._lock:
                left = len(self._inflight)
            log.warning("shutdown: %d job(s) still running; their rows stay 'running' until "
                        "recovered as stale", left)

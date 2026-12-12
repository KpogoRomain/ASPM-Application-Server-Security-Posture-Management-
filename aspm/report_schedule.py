"""Quarterly report schedule, run by the daemon as the system job `report`.

Config (aspm.yml):  report: {cadence: quarterly|monthly, schedule: true, day: 2, run_at: "07:00"}
  cadence   quarterly (default) or monthly
  schedule  false by default: nothing is ever emailed automatically until this is true
  day       day of the month on which the report is due (quarterly: only Jan/Apr/Jul/Oct count)
  run_at    local time of that day

Rules
  - The report covers the last COMPLETED quarter (or month when monthly) (D31) and goes to
    report.recipients.
  - Safe start: the first time the daemon sees the schedule enabled it only ARMS it (records
    "now" as a baseline). The first automatic report is the next due date, never a surprise
    report on the day the schedule is switched on.
  - Catch-up: if the daemon was down on the due date, the report is sent when it comes back,
    until the next due date.
  - Failures retry every 6 hours; the scheduler's existing failure alert tells the support list.
"""
from __future__ import annotations

import logging
from datetime import date, datetime, time, timedelta, timezone
from typing import Optional

from .report_job import _UNSET, cadence_of, default_period_kind
from .report_render import ReportError
from .state import get_system_job
from .timeutil import get_tz, parse_hhmm, parse_iso

log = logging.getLogger("aspm.report")

JOB = "report"
QUARTER_MONTHS = (1, 4, 7, 10)
MONTHLY = tuple(range(1, 13))
RETRY_AFTER = timedelta(hours=6)
DEFAULTS = {"schedule": False, "day": 2, "run_at": "07:00"}


def schedule_cfg(settings) -> dict:
    cfg = {**DEFAULTS, **{k: v for k, v in (settings.report or {}).items() if k in DEFAULTS}}
    cfg["day"] = min(28, max(1, int(cfg["day"])))
    return cfg


def latest_due(now_local: datetime, day: int, run_at: time,
               months: tuple = QUARTER_MONTHS) -> datetime:
    """The most recent due moment (day `day` of the given months, at run_at) not after now_local."""
    tz = now_local.tzinfo
    cands = [datetime(y, m, day, run_at.hour, run_at.minute, tzinfo=tz)
             for y in (now_local.year - 1, now_local.year) for m in months]
    return max(c for c in cands if c <= now_local)


def next_due(now_local: datetime, day: int, run_at: time, months: tuple = QUARTER_MONTHS) -> datetime:
    tz = now_local.tzinfo
    cands = [datetime(y, m, day, run_at.hour, run_at.minute, tzinfo=tz)
             for y in (now_local.year, now_local.year + 1) for m in months]
    return min(c for c in cands if c > now_local)


def due_months(settings) -> Optional[tuple]:
    """Months of the year on which a report is due; None (and an error in the log) when
    report.cadence is not understood, so nothing is ever sent on a guess."""
    try:
        return MONTHLY if cadence_of(settings) == "monthly" else QUARTER_MONTHS
    except ReportError as e:
        log.error("report schedule disabled: %s", e)
        return None


def arm(conn, now: datetime) -> None:
    ts = now.isoformat()
    conn.execute("INSERT OR IGNORE INTO system_jobs(name,last_attempt,last_success,last_error) "
                 "VALUES(?,?,?,NULL)", (JOB, ts, ts))
    conn.commit()


def report_job_due(conn, settings, now: datetime) -> bool:
    cfg = schedule_cfg(settings)
    if not cfg["schedule"]:
        return False
    tz = get_tz(settings.scheduler.timezone)
    local = now.astimezone(tz)
    run_at = parse_hhmm(cfg["run_at"])
    months = due_months(settings)
    if months is None:
        return False
    row = get_system_job(conn, JOB)
    if row is None:
        arm(conn, now)
        log.info("report schedule armed; first report due %s",
                 next_due(local, cfg["day"], run_at, months).isoformat(timespec="minutes"))
        return False
    due = latest_due(local, cfg["day"], run_at, months)
    last_ok = parse_iso(row["last_success"]).astimezone(tz) if row["last_success"] else None
    if last_ok is not None and last_ok >= due:
        return False
    if row["last_attempt"] and now - parse_iso(row["last_attempt"]) < RETRY_AFTER \
            and row["last_error"] is not None:
        return False                                   # failed recently: wait before retrying
    return True


def run_scheduled_report(settings, conn=None, now: Optional[datetime] = None, dtrack=_UNSET,
                         smtp_factory=None) -> str:
    """Generate both PDFs, save them in data/reports and email them. Raises on any failure."""
    from .report_job import build, pick_langs, templates_dir
    from .report_mail import send_report
    from .report_render import generate

    now = now or datetime.now(timezone.utc)
    today: date = now.astimezone(get_tz(settings.scheduler.timezone)).date()
    report = build(settings, default_period_kind(settings), today, now, dtrack=dtrack)
    langs = pick_langs("both", settings)
    tdir = templates_dir(settings)
    out = settings.data_dir / "reports"
    paths = generate(report, langs, tdir, out)
    sent = send_report(settings, report, dict(zip(langs, paths)), tdir, smtp_factory=smtp_factory)
    p = report["period"]
    label = f"{p.year}-Q{p.quarter}" if p.kind == "quarter" else f"{p.year}-{p.month:02d}"
    return f"{label}: {len(paths)} PDF(s) saved in {out}, emailed to {', '.join(sent)}"

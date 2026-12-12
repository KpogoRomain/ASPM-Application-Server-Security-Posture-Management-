"""Phase 8 step 2: quarterly schedule rules and the scheduled report run."""
from datetime import date, datetime, time, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from zoneinfo import ZoneInfo

import pytest

from aspm import report_metrics as M
from aspm import report_schedule as RS
from aspm.report_sample import sample_inputs
from aspm.state import connect, get_system_job

LOME = ZoneInfo("Africa/Lome")
ROOT = Path(__file__).resolve().parent.parent


def utc(*a):
    return datetime(*a, tzinfo=timezone.utc)


def cfg(**report):
    base = {"schedule": True, "day": 2, "run_at": "07:00"}
    base.update(report)
    return SimpleNamespace(report=base, scheduler=SimpleNamespace(timezone="Africa/Lome"))


def set_job(conn, *, success=None, attempt=None, error=None):
    conn.execute("DELETE FROM system_jobs WHERE name='report'")
    conn.execute("INSERT INTO system_jobs(name,last_attempt,last_success,last_error) VALUES(?,?,?,?)",
                 ("report", attempt.isoformat() if attempt else None,
                  success.isoformat() if success else None, error))
    conn.commit()


# ------------------------------------------------------------------ due dates
def test_latest_and_next_due():
    t = time(7, 0)
    at = lambda *a: datetime(*a, tzinfo=LOME)
    assert RS.latest_due(at(2026, 10, 28, 12), 2, t) == at(2026, 10, 2, 7)
    assert RS.latest_due(at(2027, 1, 2, 6, 59), 2, t) == at(2026, 10, 2, 7)    # not yet due
    assert RS.latest_due(at(2027, 1, 2, 7, 0), 2, t) == at(2027, 1, 2, 7)
    assert RS.latest_due(at(2027, 1, 1, 12), 2, t) == at(2026, 10, 2, 7)       # year boundary
    assert RS.latest_due(at(2027, 3, 31, 23), 2, t) == at(2027, 1, 2, 7)
    assert RS.next_due(at(2026, 10, 28, 12), 2, t) == at(2027, 1, 2, 7)
    assert RS.next_due(at(2026, 12, 20, 12), 2, t) == at(2027, 1, 2, 7)


def test_schedule_cfg_defaults_and_clamping():
    s = SimpleNamespace(report={})
    assert RS.schedule_cfg(s) == {"schedule": False, "day": 2, "run_at": "07:00"}
    assert RS.schedule_cfg(SimpleNamespace(report={"day": 31}))["day"] == 28
    assert RS.schedule_cfg(SimpleNamespace(report={"day": 0}))["day"] == 1
    assert RS.schedule_cfg(SimpleNamespace(report={"recipients": ["a@b.c"]}))["schedule"] is False


# ---------------------------------------------------------------- job_due rules
def test_disabled_schedule_never_runs_and_never_arms(tmp_path):
    conn = connect(tmp_path / "s.db")
    assert RS.report_job_due(conn, cfg(schedule=False), utc(2027, 1, 5, 8)) is False
    assert get_system_job(conn, "report") is None


def test_first_sight_only_arms_no_surprise_report(tmp_path):
    conn = connect(tmp_path / "s.db")
    now = utc(2026, 10, 28, 12)                       # Oct 2 due date is already past
    assert RS.report_job_due(conn, cfg(), now) is False
    row = get_system_job(conn, "report")
    assert row is not None and row["last_success"] == now.isoformat()
    assert RS.report_job_due(conn, cfg(), now + timedelta(days=30)) is False   # still no report
    assert RS.report_job_due(conn, cfg(), utc(2027, 1, 2, 6, 59)) is False     # one minute early
    assert RS.report_job_due(conn, cfg(), utc(2027, 1, 2, 7, 0)) is True       # the real due date


def test_runs_once_per_quarter(tmp_path):
    conn = connect(tmp_path / "s.db")
    set_job(conn, success=utc(2026, 7, 2, 7, 5), attempt=utc(2026, 7, 2, 7, 5))
    assert RS.report_job_due(conn, cfg(), utc(2026, 10, 2, 7, 0)) is True
    set_job(conn, success=utc(2026, 10, 2, 7, 5), attempt=utc(2026, 10, 2, 7, 5))
    assert RS.report_job_due(conn, cfg(), utc(2026, 10, 2, 9, 0)) is False
    assert RS.report_job_due(conn, cfg(), utc(2026, 12, 31, 9, 0)) is False
    assert RS.report_job_due(conn, cfg(), utc(2027, 1, 2, 7, 1)) is True


def test_catch_up_after_downtime(tmp_path):
    conn = connect(tmp_path / "s.db")
    set_job(conn, success=utc(2026, 10, 2, 7, 5), attempt=utc(2026, 10, 2, 7, 5))
    assert RS.report_job_due(conn, cfg(), utc(2027, 2, 20, 12)) is True        # missed Jan 2


def test_failed_report_retries_every_six_hours(tmp_path):
    conn = connect(tmp_path / "s.db")
    t0 = utc(2027, 1, 2, 7, 0)
    set_job(conn, success=utc(2026, 10, 2, 7, 5), attempt=t0, error="smtp refused")
    assert RS.report_job_due(conn, cfg(), t0 + timedelta(hours=1)) is False
    assert RS.report_job_due(conn, cfg(), t0 + timedelta(hours=5, minutes=59)) is False
    assert RS.report_job_due(conn, cfg(), t0 + timedelta(hours=6, minutes=1)) is True


def test_local_time_zone_is_used(tmp_path):
    conn = connect(tmp_path / "s.db")
    set_job(conn, success=utc(2026, 10, 2, 7, 5), attempt=utc(2026, 10, 2, 7, 5))
    s = SimpleNamespace(report={"schedule": True, "day": 2, "run_at": "07:00"},
                        scheduler=SimpleNamespace(timezone="Asia/Tokyo"))        # UTC+9
    assert RS.report_job_due(conn, s, utc(2027, 1, 1, 21, 59)) is False         # 06:59 local
    assert RS.report_job_due(conn, s, utc(2027, 1, 1, 22, 0)) is True           # 07:00 local


# --------------------------------------------------------------- the actual run
class FakeSMTP:
    sent = []

    def __init__(self, host, port, timeout=0):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def starttls(self):
        pass

    def send_message(self, m):
        FakeSMTP.sent.append(m)


@pytest.fixture
def env(tmp_path, monkeypatch):
    FakeSMTP.sent.clear()
    now = utc(2026, 10, 28, 9)
    rep = M.build_report(**sample_inputs(date(2026, 10, 28), now), as_of=date(2026, 10, 28), now=now,
                         period=M.make_period("quarter", date(2026, 10, 28)))
    monkeypatch.setattr("aspm.report_job.build", lambda *a, **k: rep)
    monkeypatch.setattr("aspm.report_render.write_pdf",
                        lambda html, out, base: Path(out).write_bytes(b"%PDF-1.4 fake"))
    s = SimpleNamespace(
        root=ROOT, data_dir=tmp_path / "data", scheduler=SimpleNamespace(timezone="Africa/Lome"),
        report={"schedule": True, "recipients": ["exec@corp.org", "general@corp.org"],
                "languages": ["en", "fr"]},
        notify={"smtp": {"host": "smtp.gmail.com", "port": 587}, "sender": "aspm@corp.org"})
    return s, now


def test_scheduled_run_saves_both_pdfs_and_emails_the_directors(env):
    s, now = env
    out = RS.run_scheduled_report(s, now=now, smtp_factory=FakeSMTP)
    assert "2026-Q3" in out and "2 PDF(s)" in out and "exec@corp.org, general@corp.org" in out
    saved = sorted(p.name for p in (s.data_dir / "reports").iterdir())
    assert saved == ["aspm-report-2026-Q3-en.pdf", "aspm-report-2026-Q3-fr.pdf"]
    assert len(FakeSMTP.sent) == 1 and FakeSMTP.sent[0]["To"] == "exec@corp.org, general@corp.org"
    assert len(list(FakeSMTP.sent[0].iter_attachments())) == 2


def test_scheduled_run_fails_loudly_when_email_not_configured(env):
    from aspm.report_mail import ReportMailError
    s, now = env
    s.notify = {}
    with pytest.raises(ReportMailError, match="not configured"):
        RS.run_scheduled_report(s, now=now, smtp_factory=FakeSMTP)
    assert FakeSMTP.sent == []
    assert len(list((s.data_dir / "reports").iterdir())) == 2      # PDFs are kept for a later retry


# ------------------------------------------------------------------- monthly cadence
from aspm.report_job import cadence_of, default_period_kind  # noqa: E402
from aspm.report_render import ReportError  # noqa: E402


def test_cadence_setting():
    assert cadence_of(SimpleNamespace(report={})) == "quarterly"
    assert cadence_of(SimpleNamespace(report={"cadence": "Monthly"})) == "monthly"
    assert default_period_kind(SimpleNamespace(report={"cadence": "monthly"})) == "month"
    assert default_period_kind(SimpleNamespace(report={"cadence": "quarterly"})) == "quarter"
    with pytest.raises(ReportError, match="monthly' or 'quarterly"):
        cadence_of(SimpleNamespace(report={"cadence": "weekly"}))
    assert RS.due_months(SimpleNamespace(report={})) == RS.QUARTER_MONTHS
    assert RS.due_months(SimpleNamespace(report={"cadence": "monthly"})) == RS.MONTHLY


def test_monthly_due_dates():
    t = time(7, 0)
    at = lambda *a: datetime(*a, tzinfo=LOME)
    assert RS.latest_due(at(2026, 10, 28, 12), 2, t, RS.MONTHLY) == at(2026, 10, 2, 7)
    assert RS.latest_due(at(2026, 11, 2, 6, 59), 2, t, RS.MONTHLY) == at(2026, 10, 2, 7)
    assert RS.latest_due(at(2026, 11, 2, 7, 0), 2, t, RS.MONTHLY) == at(2026, 11, 2, 7)
    assert RS.latest_due(at(2027, 1, 1, 12), 2, t, RS.MONTHLY) == at(2026, 12, 2, 7)
    assert RS.next_due(at(2026, 10, 28, 12), 2, t, RS.MONTHLY) == at(2026, 11, 2, 7)
    assert RS.next_due(at(2026, 12, 28, 12), 2, t, RS.MONTHLY) == at(2027, 1, 2, 7)


def test_monthly_job_arms_then_runs_every_month(tmp_path):
    conn = connect(tmp_path / "s.db")
    s = cfg(cadence="monthly")
    assert RS.report_job_due(conn, s, utc(2026, 10, 28, 12)) is False            # arms
    assert RS.report_job_due(conn, s, utc(2026, 11, 1, 23)) is False
    assert RS.report_job_due(conn, s, utc(2026, 11, 2, 7, 0)) is True            # first monthly report
    set_job(conn, success=utc(2026, 11, 2, 7, 5), attempt=utc(2026, 11, 2, 7, 5))
    assert RS.report_job_due(conn, s, utc(2026, 11, 20, 12)) is False
    assert RS.report_job_due(conn, s, utc(2026, 12, 2, 7, 1)) is True
    # a quarterly schedule would NOT fire in December
    assert RS.report_job_due(conn, cfg(), utc(2026, 12, 2, 7, 1)) is False


def test_unknown_cadence_never_sends_and_says_why(tmp_path, caplog):
    conn = connect(tmp_path / "s.db")
    set_job(conn, success=utc(2026, 1, 2, 7, 5), attempt=utc(2026, 1, 2, 7, 5))
    with caplog.at_level("ERROR", logger="aspm.report"):
        assert RS.report_job_due(conn, cfg(cadence="weekly"), utc(2026, 12, 2, 8)) is False
    assert "report schedule disabled" in caplog.text and "weekly" in caplog.text


def test_scheduled_monthly_run_uses_the_month_period(env, monkeypatch):
    s, now = env
    s.report["cadence"] = "monthly"
    rep = M.build_report(**sample_inputs(date(2026, 10, 28), now), as_of=date(2026, 10, 28), now=now,
                         period=M.make_period("month", date(2026, 10, 28)))
    seen = []
    monkeypatch.setattr("aspm.report_job.build", lambda settings, kind, *a, **k: seen.append(kind) or rep)
    out = RS.run_scheduled_report(s, now=now, smtp_factory=FakeSMTP)
    assert seen == ["month"] and out.startswith("2026-09:")
    assert sorted(p.name for p in (s.data_dir / "reports").iterdir()) == [
        "aspm-report-2026-09-en.pdf", "aspm-report-2026-09-fr.pdf"]
    assert FakeSMTP.sent[0]["Subject"] == ("Confidential - Security Posture Report - September 2026 / "
                                           "Confidentiel - Rapport de posture de sécurité - septembre 2026")


def test_scheduled_run_with_unknown_cadence_fails(env):
    s, now = env
    s.report["cadence"] = "weekly"
    with pytest.raises(ReportError, match="monthly' or 'quarterly"):
        RS.run_scheduled_report(s, now=now, smtp_factory=FakeSMTP)
    assert FakeSMTP.sent == []

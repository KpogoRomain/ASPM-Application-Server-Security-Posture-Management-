"""The daemon runs the report as a system job (needs the phase8_apply_patches.py edit to scheduler.py)."""
from datetime import datetime, timedelta, timezone

from test_scheduler import app, cfg, make  # noqa: F401  (fixtures and helpers reused as-is)


def test_report_job_is_off_by_default(cfg, manifests):
    s, sv, holder, _ = make(cfg, manifests, [app(("kind:app",))], now=datetime.now(timezone.utc))
    calls = []
    sv.run_report = lambda c: calls.append(1) or "ok"
    holder["now"] = datetime.now(timezone.utc) + timedelta(days=400)
    assert "report" not in s.tick()["system"] and calls == []


def test_report_job_arms_first_then_runs_when_the_next_quarter_is_due(cfg, manifests):
    cfg2 = cfg.model_copy(update={"report": {"schedule": True, "day": 1, "run_at": "00:00"}})
    s, sv, holder, _ = make(cfg2, manifests, [app(("kind:app",))], now=datetime.now(timezone.utc))
    calls = []
    sv.run_report = lambda c: calls.append(1) or "ok"
    holder["now"] = datetime.now(timezone.utc)
    assert "report" not in s.tick()["system"] and calls == []           # first tick only arms
    holder["now"] = datetime.now(timezone.utc) + timedelta(days=100)     # a later quarter has begun
    assert "report" in s.tick()["system"] and calls == [1]


def test_failed_report_raises_an_alert(cfg, manifests):
    cfg2 = cfg.model_copy(update={"report": {"schedule": True, "day": 1, "run_at": "00:00"}})
    s, sv, holder, _ = make(cfg2, manifests, [app(("kind:app",))], now=datetime.now(timezone.utc))

    def boom(c):
        raise RuntimeError("smtp refused")
    sv.run_report = boom
    holder["now"] = datetime.now(timezone.utc)
    s.tick()
    holder["now"] = datetime.now(timezone.utc) + timedelta(days=100)
    s.tick()
    assert "system:report" in sv.notifier.keys()

from datetime import datetime, timedelta, timezone

import pytest

from aspm.assets import build_assets
from aspm.dojo import DojoError
from aspm.scheduler import (Scheduler, backoff_seconds, evaluate, expand_jobs)
from aspm.state import connect, get_run, insert_run, job_history, now_iso
from aspm.timeutil import in_window
from conftest import PTYPES, ROOT, product
from fakes import FakeRunner, FakeServices

APP_DESC = ("---aspm---\nimages: [nginx:1.25-alpine]\nprod_url: https://a.example.com\n"
            "preprod_url: https://a-preprod.example.com\n---end---")


def utc(*a):
    return datetime(*a, tzinfo=timezone.utc)


@pytest.fixture
def cfg(settings, tmp_path):
    (tmp_path / "tools").symlink_to(ROOT / "tools-available")
    sch = settings.scheduler.model_copy(update={"cleanup_at": "23:59"})
    return settings.model_copy(update={"root": tmp_path, "scheduler": sch,
                                       "enrichment": {"run_at": "23:59"}})


def make(cfg, manifests, products, inline=True, now=None, **svc):
    assets = build_assets(products, PTYPES, manifests, cfg)
    holder = {"now": now}
    sv = FakeServices(cfg, assets, **svc)
    clock = (lambda: holder["now"]) if now else None
    return Scheduler(cfg, sv, clock=clock, inline=inline), sv, holder, assets


def app(tags=("kind:app", "scan:trivy", "scan:nuclei"), desc=APP_DESC, name="app"):
    return product(1, name, list(tags), desc)


def history(conn, key, status, finished):
    insert_run(conn, asset=key[0], tool=key[1], profile=key[2], env="prod", target=key[3],
               status=status, started=finished.isoformat(), finished=finished.isoformat())


def job_of(manifests, cfg, tool, profile=None, products=None, assets=None):
    assets = assets or build_assets(products or [app()], PTYPES, manifests, cfg)
    jobs, _ = expand_jobs(assets, manifests)
    return next(j for j in jobs if j.tool == tool and (profile is None or j.profile == profile))


# -------------------------------------------------------- pure decision logic
def test_expand_jobs_one_job_per_target(manifests, cfg):
    a = build_assets([product(1, "multi", ["kind:app", "scan:trivy"],
        "---aspm---\nimages: [nginx:1.25, redis:7.2]\n---end---")], PTYPES, manifests, cfg)
    jobs, _ = expand_jobs(a, manifests)
    assert sorted(j.target for j in jobs) == ["nginx:1.25", "redis:7.2"]
    bad = build_assets([product(2, "bad", ["kind:app", "scan:zap"], "")], PTYPES, manifests, cfg)
    assert expand_jobs(bad, manifests)[0] == []                 # invalid assets are never scheduled


def hist(**kw):
    base = {"running": False, "last_success": None, "last_finish": None, "consecutive_failures": 0}
    return {**base, **kw}


def test_due_logic(manifests, cfg):
    j = job_of(manifests, cfg, "nuclei", "standard")             # cadence 3d
    now = utc(2026, 10, 26, 12)
    assert evaluate(j, hist(), now, cfg).action == "run"
    assert evaluate(j, hist(), now, cfg).reason == "never run"
    d = evaluate(j, hist(last_success=now - timedelta(days=2)), now, cfg)
    assert d.action == "wait" and "not due until" in d.reason
    d = evaluate(j, hist(last_success=now - timedelta(days=4)), now, cfg)
    assert d.action == "run" and "due since" in d.reason
    assert evaluate(j, hist(running=True), now, cfg).reason == "already running"


def test_failure_backoff(manifests, cfg):
    j = job_of(manifests, cfg, "nuclei", "standard")
    now = utc(2026, 10, 26, 12)
    def d(cf, ago_min):
        return evaluate(j, hist(consecutive_failures=cf, last_finish=now - timedelta(minutes=ago_min)), now, cfg)
    assert [backoff_seconds(i) for i in (0, 1, 2, 3, 9)] == [0, 600, 1800, 3600, 3600]
    assert d(1, 5).action == "wait" and "cooldown" in d(1, 5).reason
    assert d(1, 11).action == "run"
    assert d(2, 20).action == "wait" and d(2, 31).action == "run"
    assert d(3, 45).action == "wait" and d(3, 61).action == "run"


def test_start_window(manifests, cfg):
    j = job_of(manifests, cfg, "zap", products=[product(1, "z", ["kind:app", "scan:zap"],
               "---aspm---\npreprod_url: https://z-preprod.example.com\n---end---")])
    assert j.manifest.window == "01:00-05:00"
    assert evaluate(j, hist(), utc(2026, 10, 26, 12), cfg).reason == "outside start window 01:00-05:00"
    assert evaluate(j, hist(), utc(2026, 10, 26, 2, 30), cfg).action == "run"
    assert evaluate(j, hist(), utc(2026, 10, 26, 5, 0), cfg).action == "wait"      # end exclusive


def test_window_crossing_midnight():
    t = lambda h, m: utc(2026, 1, 1, h, m)
    assert in_window(t(23, 0), "22:00-04:00") and in_window(t(3, 59), "22:00-04:00")
    assert not in_window(t(4, 0), "22:00-04:00") and not in_window(t(12, 0), "22:00-04:00")
    assert in_window(t(12, 0), None)


def test_gmp_jobs_are_executable_and_unknown_runner_types_are_skipped(manifests, cfg):
    j = job_of(manifests, cfg, "gvm", products=[product(1, "srv", ["kind:server", "scan:gvm"],
               "---aspm---\nhosts: [203.0.113.5]\n---end---", ptype=8)])
    assert evaluate(j, hist(), utc(2026, 10, 26, 1), cfg).action == "run"          # inside the 00:00-06:00 window
    assert evaluate(j, hist(), utc(2026, 10, 26, 12), cfg).reason.startswith("outside start window")
    j.manifest = j.manifest.model_copy(update={"runner": "ssh"})                    # a runner nobody implemented
    assert evaluate(j, hist(), utc(2026, 10, 26, 1), cfg).action == "skip"


# ------------------------------------------------------------- orchestration
def test_first_tick_syncs_and_respects_global_limit(cfg, manifests):
    s, sv, _, _ = make(cfg, manifests, [app()])
    r1 = s.tick()
    assert sv.sync_calls == 1 and len(r1["started"]) == 2            # 3 jobs due, limit 2
    r2 = s.tick()
    assert len(r2["started"]) == 1                                   # the remaining one
    r3 = s.tick()
    assert r3["started"] == [] and r3["waiting"] == 3
    rows = s.conn.execute("SELECT status FROM runs").fetchall()
    assert len(rows) == 3 and all(r["status"] == "success" for r in rows)


def test_fresh_assets_are_not_resynced(cfg, manifests):
    s, sv, _, _ = make(cfg, manifests, [app()])
    s.tick(); s.tick()
    assert sv.sync_calls == 1                                        # assets.json is < 30 min old


def test_missed_period_causes_exactly_one_catch_up_run(cfg, manifests):
    s, sv, _, assets = make(cfg, manifests, [app(("kind:app", "scan:trivy"))])
    key = ("app", "trivy", "image", "nginx:1.25-alpine")
    history(s.conn, key, "success", datetime.now(timezone.utc) - timedelta(days=60))
    assert len(s.tick()["started"]) == 1
    assert s.tick()["started"] == []                                 # not 8 more catch-ups
    assert s.conn.execute("SELECT count(*) FROM runs").fetchone()[0] == 2


def test_failed_job_is_retried_only_after_cooldown(cfg, manifests):
    s, sv, _, _ = make(cfg, manifests, [app(("kind:app", "scan:trivy"))])
    key = ("app", "trivy", "image", "nginx:1.25-alpine")
    history(s.conn, key, "failed", datetime.now(timezone.utc) - timedelta(minutes=3))
    assert s.tick()["started"] == []
    s.conn.execute("DELETE FROM runs"); s.conn.commit()
    history(s.conn, key, "failed", datetime.now(timezone.utc) - timedelta(minutes=12))
    assert len(s.tick()["started"]) == 1
    h = job_history(s.conn, *key)
    assert h["consecutive_failures"] == 0 and h["last_success"]      # success resets the streak


def test_scan_off_invalid_and_non_docker_not_started(cfg, manifests):
    products = [product(1, "off", ["kind:app", "scan:nuclei", "scan:off"], APP_DESC),
                product(2, "bad", ["kind:app", "scan:zap"], "")]
    s, sv, _, _ = make(cfg, manifests, products)
    r = s.tick()
    assert r["started"] == [] and r["skipped"] == 0
    assert any(k.startswith("asset-errors:bad") for k in sv.notifier.keys())


def test_exclusive_tools_block_each_other(cfg, manifests):
    zap = product(1, "z", ["kind:app", "scan:zap"], "---aspm---\npreprod_url: https://z-preprod.example.com\n---end---")
    s, sv, _, _ = make(cfg, manifests, [zap], now=utc(2026, 10, 26, 2, 30))
    insert_run(s.conn, asset="srv", tool="gvm", profile="p", status="running", started=now_iso(), target="t")
    assert s.tick()["started"] == []                                 # zap may not run during gvm


def test_assets_sync_failure_alerts_and_does_not_crash(cfg, manifests):
    s, sv, _, _ = make(cfg, manifests, [app()])
    sv.sync_error = DojoError("401 bad token")
    r = s.tick()
    assert r["started"] == [] and "dojo-unreachable" in sv.notifier.keys()


def test_assets_sync_failure_keeps_using_last_assets(cfg, manifests):
    s, sv, holder, _ = make(cfg, manifests, [app(("kind:app", "scan:trivy"))],
                            now=datetime.now(timezone.utc))
    holder["now"] = datetime.now(timezone.utc)
    s.tick()                                                         # syncs fine, runs trivy
    sv.sync_error = DojoError("down")
    holder["now"] = datetime.now(timezone.utc) + timedelta(hours=2)  # assets.json now stale
    s.tick()
    assert "dojo-unreachable" in sv.notifier.keys()                  # alerted, scheduler still alive


def test_daily_system_jobs_run_once_per_day(cfg, manifests):
    cfg2 = cfg.model_copy(update={"enrichment": {"run_at": "00:00"},
                                  "scheduler": cfg.scheduler.model_copy(update={"cleanup_at": "00:00"})})
    s, sv, holder, _ = make(cfg2, manifests, [app(("kind:app",))], now=datetime.now(timezone.utc))
    holder["now"] = datetime.now(timezone.utc)
    r1 = s.tick()
    assert "enrichment" in r1["system"] and "cleanup" in r1["system"]
    assert sv.enrich_calls == 1 and sv.purge_calls == 1
    holder["now"] = datetime.now(timezone.utc)
    r2 = s.tick()
    assert "enrichment" not in r2["system"] and sv.enrich_calls == 1
    holder["now"] = datetime.now(timezone.utc) + timedelta(days=1, hours=1)
    s.tick()
    assert sv.enrich_calls == 2 and sv.purge_calls == 2


def test_failed_enrichment_alerts_and_retries_after_an_hour(cfg, manifests):
    cfg2 = cfg.model_copy(update={"enrichment": {"run_at": "00:00"}})
    s, sv, holder, _ = make(cfg2, manifests, [app(("kind:app",))], now=datetime.now(timezone.utc))
    sv.run_enrichment = lambda c, a: (_ for _ in ()).throw(RuntimeError("dojo 500"))
    holder["now"] = datetime.now(timezone.utc)
    s.tick()
    assert "system:enrichment" in sv.notifier.keys()
    holder["now"] = datetime.now(timezone.utc) + timedelta(minutes=10)
    assert "enrichment" not in s.tick()["system"]                    # too soon
    holder["now"] = datetime.now(timezone.utc) + timedelta(hours=1, minutes=5)
    assert "enrichment" in s.tick()["system"]


def test_health_alerts(cfg, manifests):
    s, sv, holder, _ = make(cfg, manifests, [app(("kind:app", "scan:nuclei"))], now=datetime.now(timezone.utc))
    holder["now"] = datetime.now(timezone.utc)
    ago = lambda **k: datetime.now(timezone.utc) - timedelta(**k)
    k_std = ("app", "nuclei", "standard", "https://a-preprod.example.com")
    k_pas = ("app", "nuclei", "passive", "https://a.example.com")
    for _ in range(3):
        history(s.conn, k_std, "failed", ago(hours=5))                  # 3 failures in a row
    history(s.conn, k_pas, "success", ago(days=10))                     # silent for 10 d (cadence 3 d)
    sv.disk = 91.0
    s.tick()
    assert any(k.startswith("jobfail:app/nuclei/standard") for k in sv.notifier.keys())
    assert any(k.startswith("stale:app/nuclei/passive") for k in sv.notifier.keys())
    assert "disk" in sv.notifier.keys()


def test_health_runs_at_most_once_per_interval(cfg, manifests):
    s, sv, holder, _ = make(cfg, manifests, [app(("kind:app",))], now=datetime.now(timezone.utc))
    holder["now"] = datetime.now(timezone.utc)
    assert "health" in s.tick()["system"]
    assert "health" not in s.tick()["system"]


def test_threaded_mode_runs_jobs_in_parallel_within_limits(cfg, manifests):
    s, sv, _, _ = make(cfg, manifests, [app()], inline=False)
    r = s.tick()
    assert len(r["started"]) == 2
    assert s.wait_idle(30)
    done = s.conn.execute("SELECT status FROM runs").fetchall()
    assert len(done) == 2 and all(x["status"] == "success" for x in done)
    r2 = s.tick()
    assert len(r2["started"]) == 1
    s.close(wait_s=30)
    assert s.conn.execute("SELECT count(*) FROM runs WHERE status='success'").fetchone()[0] == 3


def test_daemon_start_frees_slots_held_by_runs_orphaned_by_a_reboot(cfg, manifests):
    import threading
    sch, sv, holder, assets = make(cfg, manifests, [app()])
    rid = insert_run(sch.conn, asset="app", tool="trivy", profile="image", env="prod", target="x",
                     status="running", started=now_iso())          # started seconds ago, daemon then died
    stop = threading.Event(); stop.set()                           # start-up work only, no ticks
    sch.run_forever(stop)
    assert get_run(sch.conn, rid)["status"] == "failed"
    assert "stale" in get_run(sch.conn, rid)["error"]

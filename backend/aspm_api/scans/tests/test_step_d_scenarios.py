"""Step D scenarios: the API and the REAL daemon (aspm.scheduler.Scheduler with the orchestrator's fakes for Dojo
and Docker) on one state.db, using the shipped tool manifests and this package's real runtime (assets.json,
manifests, state.db). Skipped when the orchestrator's tests/ folder is not next to backend/."""
import importlib.util
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from .conftest import FakeAudit, FakeLinks, find_contract_file


def _root():
    for p in Path(__file__).resolve().parents:
        if (p / "tests" / "fakes.py").exists() and (p / "tests" / "test_scheduler.py").exists():
            return p
    return None


ROOT = _root()
if ROOT is None or find_contract_file("events.schema.json") is None:
    pytest.skip("orchestrator tests/ or contracts not found", allow_module_level=True)

sys.path.insert(0, str(ROOT / "tests"))


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


orch_conftest = _load("_orch_conftest_for_wp5_d", ROOT / "tests" / "conftest.py")
orch_fakes = _load("_orch_fakes_for_wp5_d", ROOT / "tests" / "fakes.py")
orch_sched = _load("_orch_test_scheduler_for_wp5_d", ROOT / "tests" / "test_scheduler.py")
settings, manifests, cfg = orch_conftest.settings, orch_conftest.manifests, orch_sched.cfg     # fixtures, re-registered

from fastapi import FastAPI                                                     # noqa: E402
from fastapi.testclient import TestClient                                       # noqa: E402

from aspm.state import insert_run, now_iso, recover_stale                       # noqa: E402

from aspm_api.scans import deps                                                 # noqa: E402
from aspm_api.scans.limits import StreamLimiter                                 # noqa: E402
from aspm_api.scans.redaction import Redactor                                   # noqa: E402
from aspm_api.scans.router import router                                        # noqa: E402
from aspm_api.scans.runtime import OrchestratorRuntime                          # noqa: E402
from aspm_api.scans.service import ScanService                                  # noqa: E402
from aspm_api.scans.stream import StreamSettings                                # noqa: E402
from .test_step_c_events import parse, validator                                # noqa: E402

PROD = {"scan": "nuclei", "profile": "passive"}
DESC_BILLING = ("---aspm---\nimages: [nginx:1.25-alpine]\nprod_url: https://a.example.com\n"
                "preprod_url: https://a-preprod.example.com\n---end---")
DESC_PROD_ONLY = "---aspm---\nprod_url: https://prod.example.com\n---end---"
DESC_ZAP = "---aspm---\npreprod_url: https://p.example.com\n---end---"
DESC_ZAP_AUTH = DESC_ZAP.replace("---end---", "authorization:\n  ref: SEC-42\n  expires: 2099-12-31\n---end---")
USER = "user-uuid-1"
FAST = StreamSettings(poll_seconds=0.05, heartbeat_seconds=0.2, max_seconds=0.6, retry_ms=10)   # ends by itself


class ZapAwareRunner(orch_fakes.FakeRunner):
    """The orchestrator's fake writes the output files of -o/--output tools; ZAP's report goes to /zap/wrk."""

    def run_step(self, argv, *a, **kw):
        rc = super().run_step(argv, *a, **kw)
        for arg in argv:
            if arg.endswith(":/zap/wrk"):
                (Path(arg.rsplit(":", 1)[0]) / "zap.xml").write_text("<OWASPZAPReport/>")
        return rc


class BlockingRunner(ZapAwareRunner):
    """Holds the scan inside its scanner step until released: a scan that is really running."""

    def __init__(self):
        super().__init__()
        self.entered, self.release = threading.Event(), threading.Event()

    def run_step(self, *a, **kw):
        self.entered.set()
        assert self.release.wait(20), "test forgot to release the runner"
        return super().run_step(*a, **kw)


def build_world(cfg, manifests, runner=None):
    products = [orch_conftest.product(1, "billing", ["kind:app", "scan:nuclei", "scan:trivy"], DESC_BILLING),
                orch_conftest.product(2, "prod-only", ["kind:app", "scan:nuclei"], DESC_PROD_ONLY),
                orch_conftest.product(3, "zap-noauth", ["kind:app", "scan:zap"], DESC_ZAP),
                orch_conftest.product(4, "zap-auth", ["kind:app", "scan:zap"], DESC_ZAP_AUTH)]
    svc = {"runner": runner or ZapAwareRunner()}
    daemon, sv, _, _ = orch_sched.make(cfg, manifests, products, inline=True, **svc)
    sv.sync_assets(daemon.conn)                                           # the daemon's own assets.json
    rt = OrchestratorRuntime(settings=cfg)                                # the API reads the same files
    audit, links = FakeAudit(), FakeLinks()
    service = ScanService(connect=rt.connect, assets=rt.assets, manifests=rt.manifests, audit=audit, links=links,
                          redact=Redactor(rt.secret_values), runs_dir=rt.runs_dir,
                          raw_retention_days=rt.raw_retention_days)
    app = FastAPI()
    app.include_router(router, prefix="/api/v1")
    for dep in (deps.scans_read, deps.scans_launch, deps.scans_cancel):
        app.dependency_overrides[dep] = lambda: None
    app.dependency_overrides[deps.get_scan_service] = lambda: service
    app.dependency_overrides[deps.get_current_user] = lambda: {"id": USER}
    app.dependency_overrides[deps.get_stream_settings] = lambda: FAST
    app.dependency_overrides[deps.get_stream_limiter] = lambda: StreamLimiter(5)
    return SimpleNamespace(daemon=daemon, sv=sv, rt=rt, client=TestClient(app), audit=audit, links=links, cfg=cfg,
                           manifests=manifests, runner=runner)


@pytest.fixture
def world(cfg, manifests):
    return build_world(cfg, manifests)


def launch(w, asset="billing", scanner="nuclei", profile="passive", target=None):
    body = {"asset_id": asset, "scanner": scanner, "profile": profile}
    if target:
        body["target"] = target
    return w.client.post("/api/v1/scans", json=body)


def scan(w, sid):
    r = w.client.get(f"/api/v1/scans/{sid}")
    assert r.status_code == 200, r.text
    return r.json()["data"]


def stream(w, sid, last_id=None):
    h = {"Last-Event-ID": str(last_id)} if last_id is not None else {}
    r = w.client.get(f"/api/v1/jobs/{sid}/events", headers=h)
    assert r.status_code == 200, r.text
    frames, comments, _ = parse(r.text)
    v = validator()
    for f in frames:
        assert not list(v.iter_errors(f["event"])), f["event"]
    return frames


def start_daemon_thread(w):
    """poll_requests in its own thread with its own Scheduler (and SQLite connection), like the real daemon."""
    from aspm.scheduler import Scheduler

    def target():
        Scheduler(w.cfg, w.sv, inline=True).poll_requests()
    t = threading.Thread(target=target, daemon=True)
    t.start()
    return t


def count_requests(w):
    return w.daemon.conn.execute("SELECT COUNT(*) FROM scan_requests").fetchone()[0]


# ---------------------------------------------------------------- policy scenarios

def test_production_profile_violation(world):
    """A preproduction-only profile cannot be run against an asset that only has a production URL."""
    r = launch(world, asset="prod-only", profile="standard")
    e = r.json()["error"]
    assert r.status_code == 422 and e["code"] == "SCAN_POLICY_VIOLATION"
    assert e["details"][0]["code"] == "PROFILE_NOT_ALLOWED" and e["details"][0]["choices"] == ["passive"]
    r = launch(world, asset="prod-only", scanner="zap", profile="full")                 # ZAP full is preprod-only too
    assert r.status_code == 422 and r.json()["error"]["code"] == "SCAN_POLICY_VIOLATION"
    assert count_requests(world) == 0
    assert world.daemon.poll_requests()["started"] == []                                # nothing for the daemon to run


def test_zap_without_authorization_then_with_it(world):
    r = launch(world, asset="zap-noauth", scanner="zap", profile="full")
    assert r.status_code == 422 and r.json()["error"]["details"][0]["code"] == "AUTHORIZATION_REQUIRED"
    assert count_requests(world) == 0
    ok = launch(world, asset="zap-auth", scanner="zap", profile="full")
    assert ok.status_code == 202 and ok.json()["data"]["environment"] == "preproduction"
    assert world.daemon.poll_requests()["started"] == [1]
    assert scan(world, "req-1")["status"] == "completed"


def test_unauthorized_target(world):
    r = launch(world, target="https://evil.example.com")
    e = r.json()["error"]
    assert r.status_code == 422 and e["details"][0]["code"] == "TARGET_INVALID"
    assert e["details"][0]["choices"] == ["https://a.example.com"]
    assert count_requests(world) == 0
    assert launch(world, target="https://a.example.com").status_code == 202


def test_duplicate_while_active_but_not_after_it_finished(world):
    assert launch(world).status_code == 202
    dup = launch(world)
    assert dup.status_code == 409 and "req-1" in dup.json()["error"]["message"]
    assert count_requests(world) == 1
    assert world.daemon.poll_requests()["started"] == [1]                               # it runs and finishes
    again = launch(world)
    assert again.status_code == 202 and again.json()["data"]["id"] == "req-2"           # a finished scan does not block


def test_an_asset_paused_after_the_request_is_rejected_by_the_daemon(world):
    """The API accepted it, then the asset was switched off: the daemon re-validates and refuses (REJECTED)."""
    assert launch(world).status_code == 202
    from aspm.assets import build_assets, write_assets_json
    paused = [orch_conftest.product(1, "billing", ["kind:app", "scan:nuclei", "scan:off"], DESC_BILLING)]
    write_assets_json(world.cfg.assets_file, build_assets(paused, orch_conftest.PTYPES, world.manifests, world.cfg))
    assert world.daemon.poll_requests()["rejected"] == 1
    s = scan(world, "req-1")
    assert (s["status"], s["error"]["code"]) == ("failed", "REJECTED") and "paused" in s["error"]["message"]
    last = stream(world, "req-1")[-1]["event"]
    assert last["event_type"] == "scan.failed" and last["data"]["error_code"] == "REJECTED"
    assert last["data"]["reason"] == "ASSET_PAUSED"


# ---------------------------------------------------------------- queued, then started

def test_queued_then_started_then_completed(world):
    for i in range(2):                                                    # both global slots are busy (limit is 2)
        insert_run(world.daemon.conn, asset=f"other{i}", tool="trivy", profile="image", env="prod",
                   target=f"t{i}", status="running", started=now_iso())
    assert launch(world).status_code == 202
    assert scan(world, "req-1")["status"] == "requested"

    assert world.daemon.poll_requests()["queued"] == 1
    assert world.daemon.poll_requests()["queued"] == 1                    # polled again: still one queued event
    s = scan(world, "req-1")
    assert (s["status"], s["stage"]) == ("queued", "queued") and "concurrency" in s["queue_reason"]
    assert [f["event"]["event_type"] for f in stream(world, "req-1")] == ["scan.requested", "scan.queued"]

    world.daemon.conn.execute("UPDATE runs SET status='success', finished=? WHERE status='running'", (now_iso(),))
    world.daemon.conn.commit()
    assert world.daemon.poll_requests()["started"] == [1]

    s = scan(world, "req-1")
    assert s["status"] == "completed" and s["run_id"] and s["trigger"] == "user" and s["requested_by"] == USER
    assert s["queue_reason"] is None and s["started_at"] and s["finished_at"]
    assert isinstance(s["result"]["dojo_test_id"], (str, type(None)))
    frames = stream(world, "req-1")
    types = [f["event"]["event_type"] for f in frames]
    assert types[:2] == ["scan.requested", "scan.queued"] and types[-1] == "scan.completed"
    assert "scan.stage_changed" in types and types.count("scan.queued") == 1
    assert [f["id"] for f in frames] == list(range(1, len(frames) + 1))
    assert world.client.get("/api/v1/scans/req-1/logs").json()["data"]["complete"] is True
    both = world.client.get(f"/api/v1/scans/run-{s['run_id']}").json()["data"]
    assert both["id"] == "req-1"                                          # the same scan by its run id


# ---------------------------------------------------------------- daemon restart

def restart_daemon(world):
    """What run_forever does at start-up: a new Scheduler process, then recover_stale(older_than_hours=0)."""
    from aspm.scheduler import Scheduler
    fresh = Scheduler(world.cfg, world.sv, inline=True)
    recover_stale(fresh.conn, older_than_hours=0)
    world.daemon = fresh


def test_a_daemon_restart_does_not_fail_a_pending_request(world):
    assert launch(world).status_code == 202                               # requested, the daemon never saw it
    for i in range(2):
        insert_run(world.daemon.conn, asset=f"other{i}", tool="trivy", profile="image", env="prod",
                   target=f"t{i}", status="success", started=now_iso(), finished=now_iso())
    restart_daemon(world)
    assert scan(world, "req-1")["status"] == "requested"                  # not failed, not lost
    assert world.daemon.poll_requests()["started"] == [1]
    assert scan(world, "req-1")["status"] == "completed"


def test_a_daemon_restart_does_not_fail_a_queued_request(world):
    for i in range(2):
        insert_run(world.daemon.conn, asset=f"other{i}", tool="trivy", profile="image", env="prod",
                   target=f"t{i}", status="running", started=now_iso())
    assert launch(world).status_code == 202
    world.daemon.poll_requests()
    assert scan(world, "req-1")["status"] == "queued"
    restart_daemon(world)                                                 # fails the two fake running rows only
    assert scan(world, "req-1")["status"] == "queued"
    assert world.daemon.poll_requests()["started"] == [1]
    assert scan(world, "req-1")["status"] == "completed"


def test_a_scan_that_was_running_when_the_daemon_died_is_shown_as_interrupted(cfg, manifests):
    """Code wins over the brief: the scan runs INSIDE the daemon, so a restart interrupts it. It is failed with
    INTERRUPTED, honestly, and the user can request it again."""
    runner = BlockingRunner()
    w = build_world(cfg, manifests, runner=runner)
    assert launch(w).status_code == 202
    t = start_daemon_thread(w)
    assert runner.entered.wait(10)
    assert scan(w, "req-1")["status"] == "running"
    from aspm.scheduler import Scheduler
    fresh = Scheduler(w.cfg, w.sv, inline=True)
    recover_stale(fresh.conn, older_than_hours=0)                         # the new daemon cleans the old row
    s = scan(w, "req-1")
    assert (s["status"], s["error"]["code"]) == ("failed", "INTERRUPTED")
    last = stream(w, "req-1")[-1]["event"]
    assert last["event_type"] == "scan.failed" and last["data"]["error_code"] == "INTERRUPTED"
    runner.release.set()
    t.join(20)
    assert launch(w).status_code == 202                                   # a failed scan does not block a new request


def test_a_request_claimed_but_never_run_stays_visible(world):
    """Known orchestrator gap (reported, not fixable here): claimed with no run row. The API shows it as requested."""
    assert launch(world).status_code == 202
    world.daemon.conn.execute("UPDATE scan_requests SET status='claimed' WHERE id=1")
    world.daemon.conn.commit()
    s = scan(world, "req-1")
    assert (s["status"], s["stage"], s["run_id"]) == ("requested", "requested", None)


# ---------------------------------------------------------------- SSE reconnect on a real, running scan

def test_sse_reconnect_in_the_middle_of_a_real_run(cfg, manifests):
    runner = BlockingRunner()
    w = build_world(cfg, manifests, runner=runner)
    assert launch(w).status_code == 202
    t = start_daemon_thread(w)
    assert runner.entered.wait(10)                                        # the scan is inside its scanner step
    first = stream(w, "req-1")                                            # connection 1 ends (server cap): a drop
    ids1 = [f["id"] for f in first]
    assert ids1 and ids1 == list(range(1, len(ids1) + 1))
    assert first[-1]["event"]["event_type"] != "scan.completed"
    assert scan(w, "req-1")["status"] == "running"

    runner.release.set()                                                  # the scan carries on and finishes
    t.join(20)
    rest = stream(w, "req-1", last_id=ids1[-1])                           # connection 2 resumes with Last-Event-ID
    ids2 = [f["id"] for f in rest]
    assert ids2 and ids2[0] == ids1[-1] + 1 and ids2 == list(range(ids2[0], ids2[0] + len(ids2)))
    assert rest[-1]["event"]["event_type"] == "scan.completed"
    whole = stream(w, "req-1")
    assert [f["id"] for f in whole] == ids1 + ids2                        # nothing missed, nothing repeated
    assert [f["raw"] for f in whole] == [f["raw"] for f in first] + [f["raw"] for f in rest]
    for k in range(len(whole) + 1):                                       # resume from every possible point
        suffix = stream(w, "req-1", last_id=k)
        assert [f["id"] for f in suffix] == [f["id"] for f in whole][k:]

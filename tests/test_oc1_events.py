"""OC-1 step 2: stage hooks, run events, trigger/request recording, stale-run events."""
import json
from datetime import datetime, timedelta, timezone

import pytest
from typer.testing import CliRunner

import aspm.cli as cli
import aspm.pipeline as pipeline
from aspm.assets import build_assets, write_assets_json
from aspm.config import Secrets, load_settings
from aspm.dtrack import DTrackError
from aspm.gate import GateError
from aspm.pipeline import execute_job
from aspm.state import (append_event, connect, get_run, insert_run, list_events,
                        recover_stale, scan_key)
from conftest import PTYPES, ROOT, TEST_CONFIG, product
from fakes import FakeDojo, FakeRunner
from test_scheduler import app as sched_app, cfg, make   # noqa: F401  (cfg is a fixture)

NOW = datetime(2026, 10, 25, 10, 0)
IMAGE = "nginx:1.25-alpine"


@pytest.fixture
def env(settings, manifests, tmp_path):
    s = settings.model_copy(update={"root": tmp_path})
    a = build_assets([product(1, "app", ["kind:app", "scan:trivy", "scan:nuclei"],
        "---aspm---\nimages: [nginx:1.25-alpine]\nprod_url: https://a.example.com\n---end---")],
        PTYPES, manifests, s)[0]
    return dict(settings=s, conn=connect(s.state_db), secrets=Secrets(None), asset=a)


def job(env, manifests, tool="trivy", profile="image", target=IMAGE, **kw):
    return dict(manifest=manifests[tool], profile_name=profile, target=target, now=NOW, **env, **kw)


class FakeDT:
    def __init__(self, fail=False):
        self.fail = fail

    def upload_bom(self, name, version, path):
        if self.fail:
            raise DTrackError("dt down")


class Enricher:
    def run_for_test(self, test_id, weight):
        from aspm.enrich import EnrichStats
        return EnrichStats(examined=3, changed=3)


def events_of(env, res):
    return list_events(env["conn"], scan_key(res.run_id, None))


# ------------------------------------------------------------------ happy path

def test_full_run_records_ordered_stages_and_a_completed_event(env, manifests):
    res = execute_job(**job(env, manifests, runner=FakeRunner(), dojo=FakeDojo(),
                            dtrack=FakeDT(), enricher=Enricher()))
    assert res.status == "success", res.error
    ev = events_of(env, res)
    assert [e["sequence"] for e in ev] == list(range(1, len(ev) + 1))      # 1, 2, 3 ... no gaps
    stages = [e["data"]["stage"] for e in ev if e["event_type"] == "scan.stage_changed"]
    assert stages[:3] == ["initializing", "running", "processing"]
    assert {"importing", "enriching", "uploading_sbom"} <= set(stages)
    assert ev[-1]["event_type"] == "scan.completed"
    assert ev[-1]["data"] == {"status": "completed", "findings_total": 3, "dojo_test_id": 42}
    assert get_run(env["conn"], res.run_id)["stage"] == stages[-1]         # final stage is kept
    assert res.error_code is None


def test_an_unchanged_stage_is_not_repeated(env, manifests):
    res = execute_job(**job(env, manifests, runner=FakeRunner(), dojo=FakeDojo()))
    stages = [e["data"]["stage"] for e in events_of(env, res) if e["event_type"] == "scan.stage_changed"]
    assert all(a != b for a, b in zip(stages, stages[1:]))


def test_no_import_run_skips_import_stages(env, manifests):
    res = execute_job(**job(env, manifests, runner=FakeRunner(), dojo=FakeDojo(), do_import=False))
    stages = [e["data"]["stage"] for e in events_of(env, res) if e["event_type"] == "scan.stage_changed"]
    assert stages == ["initializing", "running", "processing"]


# ------------------------------------------------------- who started the run

def test_direct_call_leaves_trigger_and_request_empty(env, manifests):
    res = execute_job(**job(env, manifests, runner=FakeRunner(), dojo=FakeDojo()))
    row = get_run(env["conn"], res.run_id)
    assert row["trigger_kind"] is None and row["request_id"] is None
    assert events_of(env, res)                                             # keyed run-<id>


def test_api_request_events_use_the_request_key(env, manifests):
    res = execute_job(**job(env, manifests, runner=FakeRunner(), dojo=FakeDojo(),
                            trigger="api", request_id=7))
    row = get_run(env["conn"], res.run_id)
    assert (row["trigger_kind"], row["request_id"]) == ("api", 7)
    assert list_events(env["conn"], "req-7")[-1]["event_type"] == "scan.completed"
    assert list_events(env["conn"], scan_key(res.run_id, None)) == []


def test_events_continue_after_events_written_before_the_run(env, manifests):
    """The API/poller will write scan.requested first; the pipeline must continue the sequence."""
    append_event(env["conn"], "req-9", "scan.requested", {"asset": "app"})
    execute_job(**job(env, manifests, runner=FakeRunner(), dojo=FakeDojo(), trigger="api", request_id=9))
    ev = list_events(env["conn"], "req-9")
    assert ev[0]["event_type"] == "scan.requested" and ev[1]["sequence"] == 2


def test_cli_run_is_recorded_as_cli(manifests, tmp_path, monkeypatch):
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    (cfg_dir / "aspm.yml").write_text(TEST_CONFIG.read_text())
    (tmp_path / "tools").symlink_to(ROOT / "tools-available")
    s = load_settings(cfg_dir / "aspm.yml")
    write_assets_json(s.assets_file, build_assets([product(1, "demo-webapp", ["kind:app", "scan:trivy"],
        "---aspm---\nimages: [nginx:1.25-alpine]\n---end---")], PTYPES, manifests, s))
    monkeypatch.setattr(cli, "make_runner", lambda: FakeRunner())
    out = CliRunner().invoke(cli.app, ["--config", str(cfg_dir / "aspm.yml"), "run", "demo-webapp",
                                       "--tool", "trivy", "--no-import"])
    assert out.exit_code == 0, out.output
    assert get_run(connect(s.state_db), 1)["trigger_kind"] == "cli"


def test_scheduler_run_is_recorded_as_scheduler(cfg, manifests):          # noqa: F811
    s, _, _, _ = make(cfg, manifests, [sched_app()])
    assert s.tick()["started"]
    kinds = {r["trigger_kind"] for r in s.conn.execute("SELECT trigger_kind FROM runs")}
    assert kinds == {"scheduler"}


# ------------------------------------------------------------- failure codes

@pytest.mark.parametrize("kw, status, code", [
    (dict(runner=FakeRunner(exit_code=1), dojo=FakeDojo()), "failed", "STEP_FAILED"),
    (dict(runner=FakeRunner(timeout=True), dojo=FakeDojo()), "timeout", "TIMEOUT"),
    (dict(runner=FakeRunner(), dojo=FakeDojo(reimport_status=500)), "failed", "IMPORT_FAILED"),
    (dict(runner=FakeRunner(), dojo=FakeDojo(), dtrack=FakeDT(fail=True)), "failed", "IMPORT_FAILED"),
    (dict(runner=FakeRunner(skip_outputs={"trivy-image.json"}), dojo=FakeDojo()), "failed", "STEP_FAILED"),
])
def test_failure_events_carry_stage_and_code(env, manifests, kw, status, code):
    res = execute_job(**job(env, manifests, **kw))
    assert (res.status, res.error_code) == (status, code)
    last = events_of(env, res)[-1]
    assert last["event_type"] == "scan.failed"
    assert last["data"]["error_code"] == code and last["data"]["status"] == "failed"
    assert last["data"]["stage"] and last["data"]["error"]


def test_unexpected_error_is_reported_as_unexpected(env, manifests, monkeypatch):
    monkeypatch.setattr(pipeline, "_collect", lambda plan: (_ for _ in ()).throw(ValueError("boom")))
    res = execute_job(**job(env, manifests, runner=FakeRunner(), dojo=FakeDojo()))
    assert res.status == "failed" and res.error_code == "UNEXPECTED"
    assert events_of(env, res)[-1]["data"]["error_code"] == "UNEXPECTED"


def test_long_error_text_is_truncated_in_the_event_only(env, manifests, monkeypatch):
    monkeypatch.setattr(pipeline, "_collect", lambda plan: (_ for _ in ()).throw(OSError("x" * 2000)))
    res = execute_job(**job(env, manifests, runner=FakeRunner(), dojo=FakeDojo()))
    assert len(events_of(env, res)[-1]["data"]["error"]) == 500
    assert len(get_run(env["conn"], res.run_id)["error"]) == 2000          # the run row is untouched


# ------------------------------------------------------- hooks never hurt a scan

def test_a_failing_hook_never_fails_the_scan(env, manifests, monkeypatch):
    def broken(*a, **k):
        raise RuntimeError("event store unavailable")
    monkeypatch.setattr(pipeline, "set_run_stage", broken)
    monkeypatch.setattr(pipeline, "append_event", broken)
    res = execute_job(**job(env, manifests, runner=FakeRunner(), dojo=FakeDojo()))
    assert res.status == "success" and get_run(env["conn"], res.run_id)["status"] == "success"


def test_gate_refusal_writes_no_run_and_no_events(env, manifests):
    for _ in range(2):
        env["conn"].execute("INSERT INTO runs(asset,tool,profile,status,started) VALUES('x','zap','p','running',?)",
                            (datetime.now(timezone.utc).isoformat(timespec="seconds"),))
    env["conn"].commit()
    with pytest.raises(GateError):
        execute_job(**job(env, manifests, runner=FakeRunner(), dojo=FakeDojo(), trigger="api", request_id=3))
    assert env["conn"].execute("SELECT COUNT(*) FROM run_events").fetchone()[0] == 0


# ------------------------------------------------------------- stale recovery

def test_recover_stale_tells_followers_the_scan_ended(tmp_path):
    conn = connect(tmp_path / "state.db")
    old = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat(timespec="seconds")
    plain = insert_run(conn, asset="a", tool="nuclei", profile="passive", status="running", started=old)
    asked = insert_run(conn, asset="b", tool="trivy", profile="image", status="running", started=old,
                       request_id=5, stage="importing")
    assert recover_stale(conn, older_than_hours=0) == 2
    e1 = list_events(conn, scan_key(plain, None))[-1]
    e2 = list_events(conn, "req-5")[-1]
    assert e1["event_type"] == e2["event_type"] == "scan.failed"
    assert e1["data"]["error_code"] == "INTERRUPTED"
    assert e2["data"]["stage"] == "importing"
    assert recover_stale(conn, older_than_hours=0) == 0                    # nothing is reported twice


# ------------------------------------------------------------ event store API

def test_sequences_are_independent_per_scan_and_replayable(tmp_path):
    conn = connect(tmp_path / "state.db")
    assert [append_event(conn, "req-1", "t", {"n": i}) for i in range(3)] == [1, 2, 3]
    assert append_event(conn, "req-2", "t") == 1
    assert [e["sequence"] for e in list_events(conn, "req-1", after_seq=1)] == [2, 3]
    assert [e["sequence"] for e in list_events(conn, "req-1", limit=2)] == [1, 2]
    got = list_events(conn, "req-1")[0]
    assert got["data"] == {"n": 0} and got["event_type"] == "t" and got["occurred_at"].endswith("+00:00")
    assert list_events(conn, "req-2")[0]["data"] == {}
    assert list_events(conn, "nope") == []


def test_event_data_is_valid_json_text(tmp_path):
    conn = connect(tmp_path / "state.db")
    append_event(conn, "req-1", "t", {"message": "é — ok"})
    raw = conn.execute("SELECT data FROM run_events").fetchone()[0]
    assert json.loads(raw) == {"message": "é — ok"}


def test_scan_key_forms():
    assert scan_key(12, None) == "run-12" and scan_key(12, 4) == "req-4"

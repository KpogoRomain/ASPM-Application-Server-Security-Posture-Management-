"""Every event the real orchestrator can emit must validate against contracts/events.schema.json.

Runs the real pipeline, the request poller and stale recovery with the orchestrator's own fakes, converts
each stored event to the wire format (event_id, job_id, environment names) and validates it. Run from the
project root:  python -m pytest contracts/tests -q
"""
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from jsonschema.exceptions import best_match

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT))

from aspm.assets import build_assets                                       # noqa: E402
from aspm.config import Secrets                                            # noqa: E402
from aspm.dtrack import DTrackError                                        # noqa: E402
from aspm.pipeline import execute_job                                      # noqa: E402
from aspm.scan_requests import create_request, expire_requests, reject_request, set_queued   # noqa: E402
from aspm.state import connect, insert_run, list_events, recover_stale, scan_key            # noqa: E402
from conftest import PTYPES, product, settings, manifests                  # noqa: E402,F401
from fakes import FakeDojo, FakeRunner                                     # noqa: E402

VALIDATOR = Draft202012Validator(json.loads((ROOT / "contracts" / "events.schema.json").read_text()),
                                 format_checker=Draft202012Validator.FORMAT_CHECKER)
WIRE_ENV = {"prod": "production", "preprod": "preproduction"}        # WP5 applies this in the SSE layer
NOW = datetime(2026, 10, 25, 10, 0)


def wire(key, rows):
    out = []
    for e in rows:
        data = dict(e["data"])
        if e["event_type"] == "scan.requested":
            data["environment"] = WIRE_ENV[data["environment"]]
        if e["event_type"] == "scan.completed" and data.get("dojo_test_id") is not None:
            data["dojo_test_id"] = str(data["dojo_test_id"])     # WP5 stringifies, like Scan.result
        out.append({"event_id": f"{key}:{e['sequence']}", "event_type": e["event_type"],
                    "occurred_at": e["occurred_at"], "job_id": key, "sequence": e["sequence"], "data": data})
    return out


def validate_stream(conn, key):
    events = wire(key, list_events(conn, key))
    assert events, f"no events for {key}"
    for ev in events:
        best = best_match(VALIDATOR.iter_errors(ev))
        assert best is None, f"{ev['event_type']} breaks the contract: {best.message} at {list(best.path)} in {ev}"
    return events


@pytest.fixture
def env(settings, manifests, tmp_path):
    s = settings.model_copy(update={"root": tmp_path})
    a = build_assets([product(1, "app", ["kind:app", "scan:trivy", "scan:nuclei"],
        "---aspm---\nimages: [nginx:1.25-alpine]\nprod_url: https://a.example.com\n---end---")],
        PTYPES, manifests, s)
    return dict(settings=s, conn=connect(s.state_db), secrets=Secrets(None), assets=a, manifests=manifests)


class FakeDT:
    def __init__(self, fail=False):
        self.fail = fail

    def upload_bom(self, *a):
        if self.fail:
            raise DTrackError("dt down")


class Enricher:
    def run_for_test(self, test_id, weight):
        from aspm.enrich import EnrichStats
        return EnrichStats(examined=1, changed=1)


def run(env, **kw):
    base = dict(settings=env["settings"], conn=env["conn"], secrets=env["secrets"], asset=env["assets"][0],
                manifest=env["manifests"]["trivy"], profile_name="image", target="nginx:1.25-alpine", now=NOW)
    base.update(kw)
    return execute_job(**base)


def test_successful_run_events_conform(env):
    res = run(env, runner=FakeRunner(), dojo=FakeDojo(), dtrack=FakeDT(), enricher=Enricher())
    ev = validate_stream(env["conn"], scan_key(res.run_id, None))
    assert ev[-1]["event_type"] == "scan.completed"


@pytest.mark.parametrize("kw", [
    dict(runner=FakeRunner(exit_code=1), dojo=FakeDojo()),
    dict(runner=FakeRunner(timeout=True), dojo=FakeDojo()),
    dict(runner=FakeRunner(), dojo=FakeDojo(reimport_status=500)),
    dict(runner=FakeRunner(), dojo=FakeDojo(), dtrack=FakeDT(fail=True)),
], ids=["step_failed", "timeout", "import_failed", "sbom_failed"])
def test_failed_run_events_conform(env, kw):
    res = run(env, **kw)
    ev = validate_stream(env["conn"], scan_key(res.run_id, None))
    assert ev[-1]["event_type"] == "scan.failed"


def test_request_lifecycle_events_conform(env):
    conn = env["conn"]
    r = create_request(conn, env["assets"], env["manifests"], asset="app", tool="nuclei", profile="passive",
                       target=None, requested_by="u1")
    key = f"req-{r['id']}"
    set_queued(conn, r["id"], "global concurrency limit reached (2/2 jobs running)")
    res = run(env, manifest=env["manifests"]["nuclei"], profile_name="passive",
              target="https://a.example.com", runner=FakeRunner(), dojo=FakeDojo(), trigger="api",
              request_id=r["id"])
    ev = validate_stream(conn, key)
    assert [e["event_type"] for e in ev][:2] == ["scan.requested", "scan.queued"]
    assert res.status == "success"


def test_rejected_and_expired_events_conform(env):
    conn = env["conn"]
    a = create_request(conn, env["assets"], env["manifests"], asset="app", tool="nuclei", profile="passive",
                       target=None, requested_by="u1")
    reject_request(conn, a["id"], "ASSET_PAUSED", "asset app is paused (scan:off)")
    assert validate_stream(conn, f"req-{a['id']}")[-1]["data"]["error_code"] == "REJECTED"
    b = create_request(conn, env["assets"], env["manifests"], asset="app", tool="trivy", profile="image",
                       target=None, requested_by="u1")
    later = datetime.now(timezone.utc) + timedelta(hours=30)
    assert expire_requests(conn, 24 * 3600, now=later) == 1
    assert validate_stream(conn, f"req-{b['id']}")[-1]["data"]["error_code"] == "EXPIRED"


def test_interrupted_event_conforms(env):
    conn = env["conn"]
    old = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat(timespec="seconds")
    rid = insert_run(conn, asset="app", tool="trivy", profile="image", status="running", started=old,
                     stage="importing")
    assert recover_stale(conn, older_than_hours=0) == 1
    ev = validate_stream(conn, scan_key(rid, None))
    assert ev[-1]["data"]["error_code"] == "INTERRUPTED"


def test_the_schema_rejects_nonsense():
    bad = {"event_id": "x", "event_type": "scan.stage_changed", "occurred_at": "2026-12-05T10:00:00+00:00",
           "job_id": "req-1", "sequence": 1, "data": {"stage": "teleporting", "message": None}}
    assert list(VALIDATOR.iter_errors(bad))
    assert list(VALIDATOR.iter_errors({**bad, "job_id": "scan-1", "data": {"stage": "running", "message": None}}))

"""Step C: GET /jobs/{id}/events (SSE). The OUTPUT stream is validated against contracts/events.schema.json."""
import asyncio
import json
import re
import threading
import time

import pytest
from fastapi.testclient import TestClient

from aspm.scan_requests import expire_requests, reject_request, set_queued
from aspm.state import append_event, insert_run, now_iso, recover_stale, set_run_stage, update_run

from aspm_api.scans import deps
from aspm_api.scans.events import to_wire
from aspm_api.scans.redaction import Redactor
from aspm_api.scans.stream import StreamSettings, event_stream, parse_last_event_id
from .conftest import SECRETS, find_contract_file
from .test_step_a_mapping import new_request, start_run

try:
    from jsonschema import Draft202012Validator
except ImportError:                                             # pragma: no cover
    Draft202012Validator = None

FAST = StreamSettings(poll_seconds=0.05, heartbeat_seconds=0.1, max_seconds=60.0, retry_ms=1234)
TS = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")


def validator():
    f = find_contract_file("events.schema.json")
    if f is None or Draft202012Validator is None:
        pytest.skip("contracts/events.schema.json or jsonschema not available")
    return Draft202012Validator(json.loads(f.read_text()), format_checker=Draft202012Validator.FORMAT_CHECKER)


def parse(text):
    frames, comments, retry = [], [], None
    for block in text.split("\n\n"):
        if not block.strip():
            continue
        if block.startswith(":"):
            comments.append(block[2:].strip())
        elif block.startswith("retry:"):
            retry = int(block.split(":", 1)[1])
        else:
            f = dict(line.split(": ", 1) for line in block.split("\n"))
            frames.append({"id": int(f["id"]), "event": json.loads(f["data"]), "raw": block})
    return frames, comments, retry


def use_settings(app, settings=FAST):
    app.dependency_overrides[deps.get_stream_settings] = lambda: settings


def stream(client, sid, last_id=None):
    h = {"Last-Event-ID": str(last_id)} if last_id is not None else {}
    r = client.get(f"/api/v1/jobs/{sid}/events", headers=h)
    return r, (parse(r.text) if r.headers["content-type"].startswith("text/event-stream") else ([], [], None))


def full_lifecycle(conn):
    """req-1: requested, queued, stage events, completed (a request that waited, then ran)."""
    r = new_request(conn)
    set_queued(conn, r["id"], "global concurrency limit reached (1/1 jobs running)")
    rid = start_run(conn, r, stage="initializing")
    for st, msg in (("initializing", "Preparing the scan"), ("running", "Running the scanner"),
                    ("processing", None), ("importing", "Importing the findings")):
        set_run_stage(conn, rid, r["id"], st, msg)
    update_run(conn, rid, status="success", finished=now_iso(), dojo_test_id=31, findings_total=7)
    append_event(conn, "req-1", "scan.completed", {"status": "completed", "findings_total": 7, "dojo_test_id": 31})
    return rid


# ---------------------------------------------------------------- replay and contract

def test_full_replay_validates_against_the_schema(app, client, conn):
    use_settings(app)
    full_lifecycle(conn)
    r, (frames, comments, retry) = stream(client, "req-1")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/event-stream")
    assert "no-cache" in r.headers["cache-control"] and r.headers["x-accel-buffering"] == "no"
    assert retry == 1234
    assert [f["id"] for f in frames] == list(range(1, 8))
    assert [f["event"]["event_type"] for f in frames] == [
        "scan.requested", "scan.queued", "scan.stage_changed", "scan.stage_changed", "scan.stage_changed",
        "scan.stage_changed", "scan.completed"]
    v = validator()
    for f in frames:
        ev = f["event"]
        assert not list(v.iter_errors(ev)), (ev, [e.message for e in v.iter_errors(ev)])
        assert ev["sequence"] == f["id"] and ev["event_id"] == f"req-1:{f['id']}" and ev["job_id"] == "req-1"
        assert TS.match(ev["occurred_at"])
        assert "\n" not in f["raw"].split("data: ", 1)[1].rstrip("\n")          # one line of JSON
    assert frames[0]["event"]["data"]["environment"] == "production"
    assert frames[-1]["event"]["data"] == {"status": "completed", "findings_total": 7, "dojo_test_id": "31"}
    assert comments == []                                    # a terminal event ends the stream at once


def test_every_event_type_the_orchestrator_emits_validates(app, client, conn):
    use_settings(app)
    v = validator()
    # request lifecycle, rejected
    a = new_request(conn)
    reject_request(conn, a["id"], "ASSET_PAUSED", "asset billing-portal is paused (scan:off)")
    # request that expires
    b = new_request(conn, profile="standard")
    set_queued(conn, b["id"], "busy")
    assert expire_requests(conn, 1, now=__import__("datetime").datetime.now(__import__("datetime").timezone.utc)
                           + __import__("datetime").timedelta(days=2)) == 1
    # interrupted
    insert_run(conn, asset="x", tool="trivy", profile="image", env="preprod", target="t", status="running",
               started="2026-01-01T00:00:00+00:00", stage="importing")
    assert recover_stale(conn, older_than_hours=0) >= 1
    # failed with a stage event
    c = new_request(conn, asset="prod-only", api_request_id="c")
    rid = start_run(conn, c)
    set_run_stage(conn, rid, c["id"], "running", None)
    update_run(conn, rid, status="failed", finished=now_iso(), error="boom")
    append_event(conn, f"req-{c['id']}", "scan.failed", {"status": "failed", "stage": "running",
                                                        "error_code": "STEP_FAILED", "error": "boom"})
    seen = set()
    for sid in ("req-1", "req-2", "run-1", "req-3"):
        _, (frames, _, _) = stream(client, sid)
        assert frames, sid
        for f in frames:
            assert not list(v.iter_errors(f["event"])), f["event"]
            seen.add(f["event"]["event_type"])
    assert {"scan.requested", "scan.queued", "scan.stage_changed", "scan.failed"} <= seen
    rejected = stream(client, "req-1")[1][0][-1]["event"]["data"]
    assert (rejected["error_code"], rejected["reason"]) == ("REJECTED", "ASSET_PAUSED")


def test_both_id_forms_give_the_same_stream(app, client, conn):
    use_settings(app)
    rid = full_lifecycle(conn)
    assert stream(client, "req-1")[1][0] == stream(client, f"run-{rid}")[1][0]


# ---------------------------------------------------------------- Last-Event-ID

def test_resume_after_last_event_id(app, client, conn):
    use_settings(app)
    full_lifecycle(conn)
    _, (frames, _, _) = stream(client, "req-1", last_id=4)
    assert [f["id"] for f in frames] == [5, 6, 7]
    _, (frames, comments, _) = stream(client, "req-1", last_id=7)
    assert frames == [] and "stream complete" in comments           # nothing missed, nothing repeated
    _, (frames, _, _) = stream(client, "req-1", last_id=999)
    assert frames == []


@pytest.mark.parametrize("bad", ["abc", "-1", "1.5", "99999999999999999999"])
def test_invalid_last_event_id(app, client, conn, bad):
    use_settings(app)
    full_lifecycle(conn)
    r, _ = stream(client, "req-1", last_id=bad)
    assert r.status_code == 422 and r.json()["error"]["code"] == "VALIDATION_ERROR"


def test_parse_last_event_id_units():
    assert parse_last_event_id(None) == 0 and parse_last_event_id("") == 0 and parse_last_event_id(" 7 ") == 7


# ---------------------------------------------------------------- mapping rules

def test_wire_mapping_rules():
    red = Redactor(["secret-value-123"])
    ev = lambda t, d: {"sequence": 4, "occurred_at": "2026-12-06T10:00:00+00:00", "event_type": t, "data": d}
    w = to_wire("req-9", ev("scan.requested", {"asset": "a", "scanner": "nuclei", "profile": "passive",
                                               "environment": "preprod", "target": "https://x", "extra": "no"}), red)
    assert w["data"] == {"asset": "a", "scanner": "nuclei", "profile": "passive", "environment": "preproduction",
                         "target": "https://x"}
    assert w["occurred_at"] == "2026-12-06T10:00:00Z" and w["event_id"] == "req-9:4" and w["job_id"] == "req-9"
    c = to_wire("req-9", ev("scan.completed", {"status": "completed", "findings_total": 0, "dojo_test_id": 31}), red)
    assert c["data"] == {"status": "completed", "findings_total": 0, "dojo_test_id": "31"}
    assert to_wire("req-9", ev("scan.completed", {"findings_total": None, "dojo_test_id": None}), red)["data"] == {
        "status": "completed", "findings_total": None, "dojo_test_id": None}
    long = "x" * 900 + " secret-value-123"
    f = to_wire("req-9", ev("scan.failed", {"status": "failed", "stage": "importing", "error_code": "UPSTREAM",
                                            "error": "upload used secret-value-123 " + long, "reason": "r secret-value-123"}), red)
    assert len(f["data"]["error"]) == 500 and "secret-value-123" not in json.dumps(f)
    assert to_wire("req-9", ev("scan.failed", {"status": "failed", "stage": None, "error_code": None, "error": "e"}),
                   red)["data"] == {"status": "failed", "stage": None, "error_code": None, "error": "e"}
    q = to_wire("req-9", ev("scan.queued", {"reason": "busy with secret-value-123"}), red)
    assert q["data"] == {"reason": "busy with ***"}
    assert to_wire("req-9", ev("scan.teleported", {}), red) is None


def test_secrets_in_stored_events_never_leave_the_stream(app, client, conn):
    use_settings(app)
    r = new_request(conn)
    rid = start_run(conn, r)
    set_run_stage(conn, rid, r["id"], "running", f"calling with {SECRETS[0]} and token=abcdefghijk")
    append_event(conn, "req-1", "scan.failed", {"status": "failed", "stage": "running", "error_code": "UPSTREAM",
                                                "error": f"failed: {SECRETS[1]} Authorization: Bearer zzzzzzzzzzzz1"})
    text = stream(client, "req-1")[0].text
    for leaked in (SECRETS[0], SECRETS[1], "abcdefghijk", "zzzzzzzzzzzz1"):
        assert leaked not in text


# ---------------------------------------------------------------- snapshot then stream, no invention

def test_snapshot_then_live_events(app, client, conn, db_path):
    use_settings(app)
    r = new_request(conn)
    rid = start_run(conn, r, stage="initializing")
    set_run_stage(conn, rid, r["id"], "running", None)                       # seq 2 is already stored: the snapshot

    def writer():
        import sqlite3
        time.sleep(0.4)
        c = sqlite3.connect(str(db_path), timeout=10)
        c.row_factory = sqlite3.Row
        set_run_stage(c, rid, r["id"], "importing", "live one")
        time.sleep(0.2)
        update_run(c, rid, status="success", finished=now_iso(), dojo_test_id=5, findings_total=1)
        append_event(c, "req-1", "scan.completed", {"status": "completed", "findings_total": 1, "dojo_test_id": 5})
        c.close()
    t = threading.Thread(target=writer)
    t.start()
    t0 = time.monotonic()
    _, (frames, comments, _) = stream(client, "req-1")
    t.join()
    assert [f["event"]["event_type"] for f in frames] == ["scan.requested", "scan.stage_changed",
                                                          "scan.stage_changed", "scan.completed"]
    assert [f["id"] for f in frames] == [1, 2, 3, 4] and time.monotonic() - t0 >= 0.4
    assert "heartbeat" in comments                                             # idle while waiting for the writer


def test_no_invented_progress(app, client, conn):
    r = new_request(conn)
    start_run(conn, r, stage="running")                                        # running, but only scan.requested exists
    app.dependency_overrides[deps.get_stream_settings] = lambda: StreamSettings(0.05, 0.1, 0.6, 10)
    _, (frames, comments, _) = stream(client, "req-1")
    assert [f["event"]["event_type"] for f in frames] == ["scan.requested"]
    assert "heartbeat" in comments and any("max stream time" in c for c in comments)


def test_legacy_scan_without_events_ends_when_finished(app, client, conn):
    use_settings(app)
    rid = insert_run(conn, asset="x", tool="trivy", profile="image", env="preprod", target="t", status="success",
                     started=now_iso(), finished=now_iso())
    r, (frames, comments, _) = stream(client, f"run-{rid}")
    assert r.status_code == 200 and frames == [] and "stream complete" in comments


def test_a_terminal_event_closes_the_stream_at_once(app, client, conn):
    app.dependency_overrides[deps.get_stream_settings] = lambda: StreamSettings(5.0, 30.0, 600.0, 10)   # slow timings
    full_lifecycle(conn)
    t0 = time.monotonic()
    _, (frames, _, _) = stream(client, "req-1")
    assert frames[-1]["event"]["event_type"] == "scan.completed" and time.monotonic() - t0 < 2


# ---------------------------------------------------------------- errors, permission, disconnect

def test_unknown_scan_is_a_json_404_and_never_a_stream(app, client, conn):
    use_settings(app)
    for bad in ("req-404", "run-404", "nonsense"):
        r = client.get(f"/api/v1/jobs/{bad}/events")
        assert r.status_code == 404 and r.headers["content-type"].startswith("application/json")
        assert r.json()["error"]["code"] == "NOT_FOUND"


def test_permission_is_checked_before_anything(app, conn):
    from fastapi import HTTPException

    def deny():
        raise HTTPException(status_code=403, detail="no")
    use_settings(app)
    full_lifecycle(conn)
    app.dependency_overrides[deps.scans_read] = deny
    assert TestClient(app).get("/api/v1/jobs/req-1/events").status_code == 403


def test_fails_closed_without_wp3():
    try:
        import aspm_api.security  # noqa: F401
        pytest.skip("WP3 is installed")
    except ImportError:
        pass
    from fastapi import FastAPI
    from aspm_api.scans.router import router
    a = FastAPI()
    a.include_router(router, prefix="/api/v1")
    assert TestClient(a).get("/api/v1/jobs/req-1/events").status_code == 500


class FakeRequest:
    def __init__(self, disconnect_after):
        self.calls, self.limit = 0, disconnect_after

    async def is_disconnected(self):
        self.calls += 1
        return self.calls > self.limit


def test_client_disconnect_ends_the_generator_and_closes_every_connection(service, conn, db_path):
    import sqlite3
    opened, closed = [], []

    class Tracked(sqlite3.Connection):
        def close(self):
            closed.append(1)
            super().close()

    def connect():
        c = sqlite3.connect(str(db_path), timeout=10, factory=Tracked)
        c.row_factory = sqlite3.Row
        opened.append(1)
        return c
    service._connect = connect
    new_request(conn)                                                         # requested: never finishes by itself

    async def run():
        out = []
        async for chunk in event_stream(FakeRequest(3), lambda s: service.events_after("req-1", s), 0,
                                        StreamSettings(0.01, 0.02, 60.0, 10)):
            out.append(chunk)
        return out
    out = asyncio.run(asyncio.wait_for(run(), 5))
    assert any(c.startswith("id: 1\n") for c in out) and any("heartbeat" in c for c in out)
    assert opened and len(opened) == len(closed)


def test_cancelling_the_stream_mid_way_is_clean(service, conn):
    new_request(conn)

    async def run():
        gen = event_stream(FakeRequest(10_000), lambda s: service.events_after("req-1", s), 0,
                           StreamSettings(0.01, 0.02, 60.0, 10))
        first = await gen.__anext__()
        second = await gen.__anext__()
        await gen.aclose()                                                    # what the server does on disconnect
        return first, second
    first, second = asyncio.run(asyncio.wait_for(run(), 5))
    assert first.startswith("retry:") and second.startswith("id: 1")


def test_reconnect_with_last_event_id_after_a_dropped_stream(app, client, conn):
    use_settings(app)
    full_lifecycle(conn)
    first = stream(client, "req-1")[1][0]
    got = [f["id"] for f in first]
    resumed = stream(client, "req-1", last_id=got[2])[1][0]
    assert [f["id"] for f in resumed] == got[3:]

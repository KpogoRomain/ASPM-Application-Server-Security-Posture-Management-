"""Step A: scan object mapping (CONTRACTS-001 5.4 and 6.1) through the service."""
import sqlite3

import pytest

from aspm.scan_requests import (create_request, expire_requests, link_run, mark_claimed, reject_request,
                                set_queued)
from aspm.state import append_event, insert_run, now_iso, update_run

from aspm_api.scans.errors import ScanApiError
from aspm_api.scans.mapping import SCAN_ERROR_CODES, to_z
from .conftest import ASSETS, MANIFESTS, find_contract_file


def new_request(conn, **kw):
    base = dict(asset="billing-portal", tool="nuclei", profile="passive", target=None,
                requested_by="user-uuid-1", api_request_id="rid-1")
    base.update(kw)
    return create_request(conn, ASSETS, MANIFESTS, **base)


def start_run(conn, req, **fields):
    base = dict(asset=req["asset"], tool=req["tool"], profile=req["profile"], env="prod",
                target=req["target"], status="running", started=now_iso(), stage="initializing",
                trigger_kind="api", request_id=req["id"], attempt=1)
    base.update(fields)
    rid = insert_run(conn, **base)
    mark_claimed(conn, req["id"])
    link_run(conn, req["id"], rid)
    return rid


def test_new_request_is_requested(service, conn):
    r = new_request(conn)
    s = service.get(f"req-{r['id']}")
    assert (s["id"], s["status"], s["stage"], s["run_id"]) == ("req-1", "requested", "requested", None)
    assert (s["trigger"], s["requested_by"], s["asset_id"], s["scanner"], s["profile"]) == (
        "user", "user-uuid-1", "billing-portal", "nuclei", "passive")
    assert s["environment"] == "production" and s["target"] == "https://app.example.com"
    assert s["progress"] is None and s["error"] is None and s["queue_reason"] is None
    assert s["started_at"] is None and s["finished_at"] is None and s["attempt"] == 0
    assert s["result"] == {"dojo_test_id": None, "findings_total": None}
    for k in ("requested_at", "updated_at"):
        assert s[k].endswith("Z") and "+" not in s[k]


def test_queued_shows_the_reason(service, conn):
    r = new_request(conn)
    set_queued(conn, r["id"], "global concurrency limit reached (1/1 jobs running)")
    s = service.get("req-1")
    assert (s["status"], s["stage"]) == ("queued", "queued")
    assert s["queue_reason"].startswith("global concurrency")


def test_running_follows_the_run_row_and_both_ids_work(service, conn):
    r = new_request(conn)
    rid = start_run(conn, r, stage="importing")
    by_req, by_run = service.get("req-1"), service.get(f"run-{rid}")
    assert by_req == by_run
    assert (by_req["id"], by_req["run_id"], by_req["status"], by_req["stage"]) == ("req-1", rid, "running", "importing")
    assert by_req["queue_reason"] is None and by_req["attempt"] == 1 and by_req["started_at"].endswith("Z")


def test_completed_keeps_the_final_stage_and_result(service, conn):
    r = new_request(conn)
    rid = start_run(conn, r, stage="enriching")
    update_run(conn, rid, status="success", finished=now_iso(), dojo_test_id=31, findings_total=7)
    append_event(conn, "req-1", "scan.completed", {"status": "completed", "findings_total": 7, "dojo_test_id": 31})
    s = service.get("req-1")
    assert (s["status"], s["stage"], s["error"]) == ("completed", "enriching", None)
    assert s["result"] == {"dojo_test_id": "31", "findings_total": 7} and s["finished_at"].endswith("Z")


@pytest.mark.parametrize("run_status,code,expected", [("failed", "STEP_FAILED", "STEP_FAILED"),
                                                      ("failed", "IMPORT_FAILED", "IMPORT_FAILED"),
                                                      ("timeout", "TIMEOUT", "TIMEOUT"),
                                                      ("failed", "INTERRUPTED", "INTERRUPTED")])
def test_failed_runs_take_the_error_code_from_the_terminal_event(service, conn, run_status, code, expected):
    r = new_request(conn)
    rid = start_run(conn, r, stage="running")
    update_run(conn, rid, status=run_status, finished=now_iso(), error="step failed")
    append_event(conn, "req-1", "scan.failed", {"status": "failed", "stage": "running", "error_code": code,
                                                "error": "step failed"})
    s = service.get("req-1")
    assert (s["status"], s["stage"]) == ("failed", "running")
    assert s["error"] == {"code": expected, "message": "step failed"}


def test_failed_run_without_event_still_has_a_valid_code(service, conn):
    r = new_request(conn)
    rid = start_run(conn, r)
    update_run(conn, rid, status="timeout", finished=now_iso(), error="time limit")
    assert service.get("req-1")["error"]["code"] == "TIMEOUT"
    r2 = insert_run(conn, asset="a", tool="nuclei", profile="passive", env="prod", target="t",
                    status="failed", started=now_iso(), finished=now_iso(), error="legacy")
    assert service.get(f"run-{r2}")["error"] == {"code": "UNEXPECTED", "message": "legacy"}


def test_rejected_and_expired_requests_are_failed_with_their_codes(service, conn):
    a = new_request(conn)
    reject_request(conn, a["id"], "ASSET_PAUSED", "asset billing-portal is paused (scan:off)")
    s = service.get(f"req-{a['id']}")
    assert (s["status"], s["stage"], s["run_id"]) == ("failed", "requested", None)
    assert s["error"]["code"] == "REJECTED" and "paused" in s["error"]["message"] and s["finished_at"]
    b = new_request(conn, profile="standard")
    set_queued(conn, b["id"], "busy")
    conn.execute("UPDATE scan_requests SET created_at='2020-01-01T00:00:00+00:00' WHERE id=?", (b["id"],))
    conn.commit()
    assert expire_requests(conn, 3600) == 1
    e = service.get(f"req-{b['id']}")
    assert (e["status"], e["stage"], e["error"]["code"]) == ("failed", "queued", "EXPIRED")


def test_claimed_request_without_a_run_is_shown_as_requested(service, conn):
    r = new_request(conn)
    mark_claimed(conn, r["id"])
    s = service.get("req-1")
    assert (s["status"], s["stage"], s["run_id"]) == ("requested", "requested", None)


def test_scheduler_and_legacy_runs(service, conn):
    sid = insert_run(conn, asset="billing-portal", tool="nuclei", profile="passive", env="prod",
                     target="https://app.example.com", status="success", started="2026-12-01T10:00:00+00:00",
                     finished="2026-12-01T10:05:00+00:00", trigger_kind="scheduler", stage="enriching")
    legacy = insert_run(conn, asset="x", tool="trivy", profile="image", env="preprod", target="t",
                        status="success", started="2026-11-01T10:00:00")          # no trigger, naive time
    s, old = service.get(f"run-{sid}"), service.get(f"run-{legacy}")
    assert (s["id"], s["trigger"], s["requested_by"], s["requested_at"]) == (
        f"run-{sid}", "scheduler", None, "2026-12-01T10:00:00Z")
    assert s["finished_at"] == "2026-12-01T10:05:00Z"
    assert (old["trigger"], old["environment"], old["requested_at"]) == ("cli", "preproduction", "2026-11-01T10:00:00Z")


def test_error_text_is_redacted(service, conn):
    r = new_request(conn)
    rid = start_run(conn, r)
    msg = "upload failed: Authorization: Bearer abcdefghijklmnop1234 and token=SuperSecret99"
    update_run(conn, rid, status="failed", finished=now_iso(), error=msg)
    append_event(conn, "req-1", "scan.failed", {"error_code": "UPSTREAM", "error": msg, "stage": "running"})
    text = service.get("req-1")["error"]["message"]
    assert "abcdefghijklmnop1234" not in text and "SuperSecret99" not in text and "***" in text


def test_unknown_ids_are_not_found(service, conn):
    new_request(conn)
    for bad in ("req-999", "run-999", "abc", "req-0", "req-01", "req-1; DROP", "", "run-"):
        with pytest.raises(ScanApiError) as ei:
            service.get(bad)
        assert ei.value.code == "NOT_FOUND"


def test_old_state_db_is_reported_not_migrated(tmp_path, audit, links):
    p = tmp_path / "old.db"
    c = sqlite3.connect(str(p))
    c.execute("PRAGMA user_version=2")
    c.commit()
    c.close()
    from aspm_api.scans.service import ScanService
    svc = ScanService(connect=lambda: sqlite3.connect(str(p)), assets=lambda: ASSETS, manifests=lambda: MANIFESTS)
    with pytest.raises(ScanApiError) as ei:
        svc.get("req-1")
    assert ei.value.code == "UPSTREAM_UNAVAILABLE"
    assert sqlite3.connect(str(p)).execute("PRAGMA user_version").fetchone()[0] == 2     # untouched


def test_time_helper():
    assert to_z("2026-12-04T10:00:00+00:00") == "2026-12-04T10:00:00Z"
    assert to_z("2026-12-04T11:00:00+01:00") == "2026-12-04T10:00:00Z"
    assert to_z(None) is None and to_z("garbage") is None


def test_scan_error_codes_match_the_contract_file():
    f = find_contract_file("errors.json")
    if f is None:
        pytest.skip("contracts/errors.json not found")
    import json
    assert set(SCAN_ERROR_CODES) == set(json.loads(f.read_text())["scan_error_codes"])

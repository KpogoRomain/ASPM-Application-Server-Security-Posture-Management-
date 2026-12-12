"""Read-only runs reader against a REAL state.db created by the orchestrator's own migration."""
import json
import sqlite3

import pytest

from aspm.state import append_event
from aspm_api.orchestrator import runs as R
from aspm_api.orchestrator.runs import StateDbUnavailable
from aspm_api.tests.conftest import add_request, add_run


def scans(path, **kw):
    with R.state_ro(path) as c:
        return R.list_runs(c, **kw)


# ------------------------------------------------------------------ opening
def test_missing_database(tmp_path):
    with pytest.raises(StateDbUnavailable):
        R.open_state_ro(tmp_path / "nope.db")


def test_old_schema_is_refused_and_not_migrated(tmp_path):
    old = tmp_path / "old.db"
    c = sqlite3.connect(old)
    c.execute("CREATE TABLE runs(id INTEGER)")
    c.execute("PRAGMA user_version=2")
    c.commit(); c.close()
    with pytest.raises(StateDbUnavailable) as e:
        R.open_state_ro(old)
    assert "v2" in str(e.value) and str(old) not in str(e.value)       # no path in the message
    c = sqlite3.connect(old)
    assert c.execute("PRAGMA user_version").fetchone()[0] == 2            # still untouched
    c.close()


def test_connection_is_really_read_only(state_db):
    path, _ = state_db
    with R.state_ro(path) as c:
        with pytest.raises(sqlite3.OperationalError):
            c.execute("INSERT INTO scan_requests(asset,tool,profile,created_at,updated_at) VALUES('a','b','c','d','e')")
        with pytest.raises(sqlite3.OperationalError):
            c.execute("DELETE FROM runs")


# ------------------------------------------------------------------ status mapping
def test_status_mapping_and_unmapped_rows(state_db):
    path, w = state_db
    add_run(w, status="running", finished=None, stage="importing")
    add_run(w, status="success")
    add_run(w, status="failed", error="step 'scan' exited with code 2")
    add_run(w, status="timeout", error="time limit reached")
    add_run(w, status="queued")            # never written by the orchestrator: must not appear
    add_run(w, status="skipped")           # idem
    items, total = scans(path)
    assert total == 4
    assert sorted(s["status"] for s in items) == ["completed", "failed", "failed", "running"]
    timeout = next(s for s in items if s["error"] and s["error"]["code"] == "TIMEOUT")
    assert timeout["status"] == "failed"


def test_scan_shape_matches_contract_5_4(state_db):
    path, w = state_db
    rid = add_run(w, status="success", stage="enriching", dojo_test_id=31, findings_total=7, exit_code=0)
    (s,), _ = scans(path)
    assert set(s) == {"id", "run_id", "trigger", "asset_id", "scanner", "profile", "environment", "target",
                      "requested_by", "requested_at", "status", "stage", "queue_reason", "progress",
                      "started_at", "updated_at", "finished_at", "attempt", "exit_code", "error", "result"}
    assert s["id"] == f"run-{rid}" and s["run_id"] == rid
    assert s["environment"] == "production"
    assert s["started_at"] == "2026-12-01T10:00:00Z" and s["finished_at"] == "2026-12-01T10:05:00Z"
    assert s["progress"] is None and s["queue_reason"] is None and s["error"] is None
    assert s["stage"] == "enriching"                              # final stage retained
    assert s["result"] == {"dojo_test_id": "31", "findings_total": 7}


def test_environment_mapping(state_db):
    path, w = state_db
    add_run(w, env="preprod")
    (s,), _ = scans(path)
    assert s["environment"] == "preproduction"


# ------------------------------------------------------------------ ids, trigger, requester
def test_user_request_runs_use_the_req_id_and_carry_the_requester(state_db):
    path, w = state_db
    req = add_request(w)
    rid = add_run(w, trigger_kind="api", request_id=req)
    (s,), _ = scans(path)
    assert s["id"] == f"req-{req}" and s["run_id"] == rid
    assert s["trigger"] == "user"
    assert s["requested_by"] == "11111111-2222-3333-4444-555555555555"
    assert s["requested_at"] == "2026-12-01T09:59:00Z"


def test_trigger_mapping_and_legacy_null(state_db):
    path, w = state_db
    add_run(w, trigger_kind="scheduler"); add_run(w, trigger_kind="cli"); add_run(w, trigger_kind=None)
    items, _ = scans(path, sort="id")
    assert [s["trigger"] for s in items] == ["scheduler", "cli", "cli"]
    assert all(s["requested_by"] is None for s in items)
    only_cli, n = scans(path, trigger="cli")
    assert n == 2
    assert scans(path, trigger="user")[1] == 0
    assert scans(path, trigger="bogus") == ([], 0)


def test_scan_by_request_and_run_id(state_db):
    path, w = state_db
    req = add_request(w)
    rid = add_run(w, trigger_kind="api", request_id=req)
    with R.state_ro(path) as c:
        assert R.get_scan_by_request_id(c, req)["run_id"] == rid
        assert R.get_scan_by_run_id(c, rid)["id"] == f"req-{req}"
        assert R.get_scan_by_run_id(c, 9999) is None
        assert R.get_scan_by_request_id(c, 9999) is None      # request without a run yet


# ------------------------------------------------------------------ errors
def test_error_code_comes_from_the_terminal_event(state_db):
    path, w = state_db
    rid = add_run(w, status="failed", error="DefectDojo import rejected the file", stage="importing")
    append_event(w, f"run-{rid}", "scan.failed",
                 {"status": "failed", "stage": "importing", "error_code": "IMPORT_FAILED", "error": "x"})
    (s,), _ = scans(path)
    assert s["error"]["code"] == "IMPORT_FAILED" and s["stage"] == "importing"


def test_error_code_fallbacks_without_events(state_db):
    path, w = state_db
    add_run(w, status="failed", error="stale: marked failed after crash or restart")
    add_run(w, status="failed", error="something odd")
    add_run(w, status="timeout", error="time limit reached")
    items, _ = scans(path, sort="id")
    assert [s["error"]["code"] for s in items] == ["INTERRUPTED", "UNEXPECTED", "TIMEOUT"]


def test_unknown_event_code_is_not_passed_through(state_db):
    path, w = state_db
    rid = add_run(w, status="failed", error="boom")
    append_event(w, f"run-{rid}", "scan.failed", {"error_code": "REJECTED"})    # request-only code
    (s,), _ = scans(path)
    assert s["error"]["code"] == "UNEXPECTED"


def test_error_message_is_redacted(state_db):
    path, w = state_db
    add_run(w, status="failed", error="upload failed: token=abcdef1234567890 at https://u:pw123456@dt.example/api")
    (s,), _ = scans(path)
    assert "abcdef1234567890" not in s["error"]["message"] and "pw123456" not in s["error"]["message"]


def test_updated_at_follows_the_latest_event(state_db):
    path, w = state_db
    rid = add_run(w, status="running", finished=None)
    w.execute("INSERT INTO run_events(scan_key,seq,at,type,data) VALUES(?,?,?,?,?)",
              (f"run-{rid}", 1, "2026-12-01T10:30:00+00:00", "scan.stage_changed", json.dumps({"stage": "running"})))
    w.commit()
    (s,), _ = scans(path)
    assert s["updated_at"] == "2026-12-01T10:30:00Z"


# ------------------------------------------------------------------ list behaviour
def test_filters_sort_and_pagination(state_db):
    path, w = state_db
    for i in range(5):
        add_run(w, asset="a" if i % 2 == 0 else "b", started=f"2026-12-0{i + 1}T10:00:00+00:00",
                finished=f"2026-12-0{i + 1}T10:05:00+00:00")
    add_run(w, asset="a", tool="trivy", status="failed", error="e", started="2026-12-06T10:00:00+00:00", finished=None)
    assert scans(path, asset="a")[1] == 4
    assert scans(path, asset="a", tool="trivy")[1] == 1
    assert scans(path, status="completed")[1] == 5 and scans(path, status="failed")[1] == 1
    assert scans(path, status="cancelled") == ([], 0)         # reserved, never produced
    page, total = scans(path, sort="started_at", limit=2, offset=2)
    assert total == 6 and [s["started_at"][:10] for s in page] == ["2026-12-03", "2026-12-04"]
    newest_first, _ = scans(path)                              # default: -id
    assert [s["run_id"] for s in newest_first] == sorted((s["run_id"] for s in newest_first), reverse=True)
    with pytest.raises(ValueError):
        scans(path, sort="password")


def test_nulls_sort_last(state_db):
    path, w = state_db
    add_run(w, status="running", finished=None)
    add_run(w, finished="2026-12-01T11:00:00+00:00")
    asc, _ = scans(path, sort="finished_at"); desc, _ = scans(path, sort="-finished_at")
    assert asc[-1]["finished_at"] is None and desc[-1]["finished_at"] is None


def test_last_success_by_asset(state_db):
    path, w = state_db
    add_run(w, asset="a", finished="2026-11-01T00:00:00+00:00")
    add_run(w, asset="a", finished="2026-12-02T00:00:00+00:00")
    add_run(w, asset="a", status="failed", finished="2026-12-04T00:00:00+00:00", error="x")
    add_run(w, asset="b", status="failed", finished="2026-12-04T00:00:00+00:00", error="x")
    with R.state_ro(path) as c:
        assert R.last_success_by_asset(c) == {"a": "2026-12-02T00:00:00Z"}


def test_scan_counts_window_and_running(state_db):
    from datetime import datetime, timezone
    path, w = state_db
    add_run(w, finished="2026-12-01T00:00:00+00:00")                       # inside 7 days
    add_run(w, finished="2026-11-20T00:00:00+00:00")                       # too old
    add_run(w, status="failed", error="x", finished="2026-12-02T00:00:00+00:00")
    add_run(w, status="timeout", error="x", finished="2026-11-01T00:00:00+00:00")   # too old
    add_run(w, status="running", finished=None, started="2026-12-02T09:00:00+00:00")
    add_run(w, status="queued")
    add_run(w, status="skipped")
    since = datetime(2026, 11, 25, tzinfo=timezone.utc)
    with R.state_ro(path) as c:
        assert R.scan_counts(c, since) == {"completed": 1, "failed": 1, "running": 1}


def test_schema_version_is_read_only_and_tolerant(state_db, tmp_path):
    path, _ = state_db
    assert R.schema_version(path) == 3
    assert R.schema_version(tmp_path / "missing.db") is None
    old = tmp_path / "old.db"
    c = sqlite3.connect(old); c.execute("PRAGMA user_version=2"); c.commit(); c.close()
    assert R.schema_version(old) == 2
    junk = tmp_path / "junk.db"; junk.write_bytes(b"not a database at all" * 50)
    assert R.schema_version(junk) is None

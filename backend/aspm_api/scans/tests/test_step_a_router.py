"""Step A: POST /scans, GET /scans, GET /scans/{id} over HTTP."""
import json

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from aspm.scan_requests import link_run, mark_claimed
from aspm.state import insert_run, now_iso

from aspm_api.scans import deps
from aspm_api.scans.router import router
from aspm_api.scans.service import POLICY_DETAIL_CODES
from .conftest import find_contract_file

GOOD = {"asset_id": "billing-portal", "scanner": "nuclei", "profile": "passive"}


def post(client, body=None, **kw):
    return client.post("/api/v1/scans", json=GOOD if body is None else body, **kw)


def count(conn, table="scan_requests"):
    return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def err(r):
    e = r.json()["error"]
    assert set(e) == {"code", "message", "details", "request_id"}
    return e


# ---------------------------------------------------------------- POST /scans

def test_launch_returns_202_with_a_requested_scan(client, conn, links, audit):
    r = post(client)
    assert r.status_code == 202
    body = r.json()
    assert body["meta"]["request_id"]
    d = body["data"]
    assert (d["id"], d["status"], d["stage"], d["requested_by"], d["environment"]) == (
        "req-1", "requested", "requested", "user-uuid-1", "production")
    assert count(conn) == 1
    assert links.calls == [("req-1", "user-uuid-1", body["meta"]["request_id"])]
    action, rtype, rid, outcome, meta = audit.events[-1]
    assert (action, rtype, rid, outcome) == ("scan.request", "scan", "req-1", "success")
    assert meta["asset_id"] == "billing-portal" and "password" not in json.dumps(meta).lower()


def test_environment_is_derived_and_never_accepted(client, conn):
    r = post(client, {**GOOD, "environment": "preproduction"})
    assert r.status_code == 422 and err(r)["code"] == "VALIDATION_ERROR"
    assert count(conn) == 0
    r = post(client, {**GOOD, "profile": "standard"})
    assert r.status_code == 202 and r.json()["data"]["environment"] == "preproduction"


@pytest.mark.parametrize("body", [{}, {"asset_id": "x"}, {**GOOD, "target": ""}, {**GOOD, "target": None}, {**GOOD, "scanner": 5},
                                  {**GOOD, "extra": 1}, [], "text"])
def test_malformed_bodies_are_validation_errors(client, conn, body):
    r = post(client, body)
    assert r.status_code == 422 and err(r)["code"] == "VALIDATION_ERROR" and err(r)["details"]
    assert count(conn) == 0


def test_invalid_json(client):
    r = client.post("/api/v1/scans", content=b"{not json", headers={"content-type": "application/json"})
    assert r.status_code == 422 and err(r)["code"] == "VALIDATION_ERROR"


def test_production_profile_violation(client, conn, audit):
    """An asset that only has a production URL cannot be given a preprod-only (deep) profile."""
    r = post(client, {"asset_id": "prod-only", "scanner": "nuclei", "profile": "standard"})
    e = err(r)
    assert r.status_code == 422 and e["code"] == "SCAN_POLICY_VIOLATION"
    assert e["details"][0]["code"] == "PROFILE_NOT_ALLOWED" and e["details"][0]["choices"] == ["passive"]
    assert count(conn) == 0 and audit.events[-1][3] == "failure" and audit.events[-1][:3] == ("scan.request", "asset", "prod-only")


def test_zap_without_authorization(client, conn):
    r = post(client, {"asset_id": "zap-noauth", "scanner": "zap", "profile": "baseline"})
    assert r.status_code == 422 and err(r)["details"][0]["code"] == "AUTHORIZATION_REQUIRED"
    assert count(conn) == 0
    ok = post(client, {"asset_id": "zap-auth", "scanner": "zap", "profile": "baseline"})
    assert ok.status_code == 202 and ok.json()["data"]["environment"] == "preproduction"


def test_target_must_be_one_of_the_assets_own(client, conn):
    r = post(client, {**GOOD, "target": "https://evil.example.com"})
    e = err(r)
    assert r.status_code == 422 and e["details"][0]["code"] == "TARGET_INVALID"
    assert e["details"][0]["choices"] == ["https://app.example.com"]
    assert count(conn) == 0
    assert post(client, {**GOOD, "target": "https://app.example.com"}).status_code == 202


def test_paused_asset(client):
    r = post(client, {"asset_id": "paused-app", "scanner": "nuclei", "profile": "passive"})
    assert err(r)["details"][0]["code"] == "ASSET_PAUSED"


def test_unknown_asset_is_not_found_and_unknown_tool_is_a_policy_error(client):
    r = post(client, {**GOOD, "asset_id": "nope"})
    assert (r.status_code, err(r)["code"]) == (404, "NOT_FOUND")
    r = post(client, {**GOOD, "scanner": "nmap"})
    assert (r.status_code, err(r)["details"][0]["code"]) == (422, "TOOL_UNKNOWN")


def test_duplicate_is_a_conflict(client, conn):
    assert post(client).status_code == 202
    r = post(client)
    assert (r.status_code, err(r)["code"]) == (409, "CONFLICT") and "req-1" in err(r)["message"]
    assert count(conn) == 1


def test_a_failing_link_or_audit_never_undoes_the_request(client, conn, links, audit, monkeypatch):
    monkeypatch.setattr(links, "record_scan_link", lambda *a: (_ for _ in ()).throw(RuntimeError("down")))
    monkeypatch.setattr(audit, "record", lambda *a: (_ for _ in ()).throw(RuntimeError("down")))
    assert post(client).status_code == 202 and count(conn) == 1


def test_denied_permission_creates_nothing(app, conn):
    def deny():
        raise HTTPException(status_code=403, detail="no")
    app.dependency_overrides[deps.scans_launch] = deny
    assert post(TestClient(app)).status_code == 403 and count(conn) == 0


def test_launch_refuses_to_run_unaudited(app, conn, service):
    service._audit = None
    r = post(TestClient(app))
    assert (r.status_code, err(r)["code"]) == (500, "INTERNAL_ERROR") and count(conn) == 0


def test_without_wp3_the_routes_fail_closed(conn):
    try:
        import aspm_api.security  # noqa: F401
        pytest.skip("WP3 is installed: the real permission dependency applies")
    except ImportError:
        pass
    a = FastAPI()
    a.include_router(router, prefix="/api/v1")
    c = TestClient(a)
    r = c.post("/api/v1/scans", json=GOOD)
    assert (r.status_code, err(r)["code"]) == (500, "INTERNAL_ERROR") and count(conn) == 0
    assert c.get("/api/v1/scans").status_code == 500
    assert c.get("/api/v1/scans/req-1").status_code == 500


# ---------------------------------------------------------------- GET

def test_get_one_and_not_found(client):
    post(client)
    r = client.get("/api/v1/scans/req-1")
    assert r.status_code == 200 and r.json()["data"]["id"] == "req-1" and r.json()["meta"]["request_id"]
    for bad in ("req-99", "run-1", "nonsense"):
        g = client.get(f"/api/v1/scans/{bad}")
        assert (g.status_code, err(g)["code"]) == (404, "NOT_FOUND")


def test_list_unions_requests_and_scheduler_runs_without_double_counting(client, conn):
    post(client)                                                              # req-1
    post(client, {**GOOD, "profile": "standard"})                             # req-2, will get a run
    rid = insert_run(conn, asset="billing-portal", tool="nuclei", profile="standard", env="preprod",
                     target="https://pre.example.com", status="running", started=now_iso(),
                     trigger_kind="api", request_id=2, stage="running")
    mark_claimed(conn, 2)
    link_run(conn, 2, rid)
    insert_run(conn, asset="prod-only", tool="nuclei", profile="passive", env="prod", target="t",
               status="success", started="2020-01-01T00:00:00+00:00", finished="2020-01-01T00:01:00+00:00",
               trigger_kind="scheduler")
    r = client.get("/api/v1/scans")
    body = r.json()
    assert r.status_code == 200 and body["meta"]["total"] == 3
    assert (body["meta"]["page"], body["meta"]["page_size"]) == (1, 25)
    assert [s["id"] for s in body["data"]] == ["req-2", "req-1", "run-2"]       # newest first, req-2 once
    assert body["data"][0]["status"] == "running" and body["data"][2]["trigger"] == "scheduler"
    asc = client.get("/api/v1/scans?sort=requested_at").json()["data"]
    assert [s["id"] for s in asc] == ["run-2", "req-1", "req-2"]


def test_pagination(client, conn):
    for n in range(5):
        insert_run(conn, asset=f"a{n}", tool="nuclei", profile="passive", env="prod", target="t",
                   status="success", started=f"2026-01-0{n + 1}T00:00:00+00:00", finished=now_iso())
    p2 = client.get("/api/v1/scans?page=2&page_size=2").json()
    assert p2["meta"] == {"request_id": p2["meta"]["request_id"], "page": 2, "page_size": 2, "total": 5}
    assert [s["asset_id"] for s in p2["data"]] == ["a2", "a1"]
    assert client.get("/api/v1/scans?page=9").json()["data"] == []


@pytest.mark.parametrize("qs", ["page=0", "page=x", "page_size=0", "page_size=201", "sort=status", "sort=-asset", "status=bogus", "trigger=x", "foo=1"])
def test_bad_query_parameters(client, qs):
    r = client.get(f"/api/v1/scans?{qs}")
    assert (r.status_code, err(r)["code"]) == (422, "VALIDATION_ERROR")


def test_no_internal_paths_or_stack_in_errors(client):
    r = client.get("/api/v1/scans/req-99")
    assert "Traceback" not in r.text and "/home" not in r.text and ".db" not in r.text


# ---------------------------------------------------------------- contract sync

def test_policy_detail_codes_and_http_statuses_match_errors_json():
    f = find_contract_file("errors.json")
    if f is None:
        pytest.skip("contracts/errors.json not found")
    from aspm_api.scans.errors import HTTP_STATUS
    data = json.loads(f.read_text())
    assert HTTP_STATUS == {e["code"]: e["http"] for e in data["api_errors"]}
    spv = next(e for e in data["api_errors"] if e["code"] == "SCAN_POLICY_VIOLATION")
    assert set(POLICY_DETAIL_CODES) == set(spv["details_codes"])
    assert data["request_rejection_codes_to_api"] == {"ASSET_NOT_FOUND": "NOT_FOUND", "DUPLICATE": "CONFLICT",
                                                      "*": "SCAN_POLICY_VIOLATION"}


def test_launch_permission_is_the_contract_one():
    f = find_contract_file("permissions.json")
    if f is None:
        pytest.skip("contracts/permissions.json not found")
    ids = {p["id"]: p["status"] for p in json.loads(f.read_text())["permissions"]}
    assert ids["scans.launch"] == ids["scans.read"] == "active" and ids["scans.cancel"] == "reserved"

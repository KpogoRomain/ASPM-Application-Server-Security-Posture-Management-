"""End-to-end scenario against the REAL stack, through the proxy, in the order a real deployment is used:
administrator signs in (TOTP) -> creates an operator -> the operator signs in (forced password change, TOTP enrolment) ->
is kept out of what operators may not do -> launches an authorised scan -> follows it live over SSE -> findings appear ->
the administrator reads the audit trail -> the operator is disabled and loses the session.
Tests run in file order and share the fixtures below. Nothing here deletes or edits anything that existed before."""
from __future__ import annotations

import json
import secrets

import pytest

from flowlib import EVENT_TYPES, TERMINAL, admin, brief, cfg, codes, finish_login, new_client  # noqa: F401  (fixtures: admin, cfg, codes)


@pytest.fixture(scope="module")
def operator(cfg, codes, admin):
    """A fresh operator, created by the administrator, signed in through the real forced-change and TOTP enrolment."""
    username = "e2e-op-" + secrets.token_hex(4)
    first, later = secrets.token_urlsafe(18), secrets.token_urlsafe(18)
    r = admin.post("/api/v1/users", {"username": username, "display_name": "ASPM e2e operator", "initial_password": first, "roles": ["operator"]})
    assert r.status == 201, "create operator: " + brief(r)
    user = r.data
    api = new_client(cfg)
    secret, password = finish_login(api, codes, username, first, new_password=later)
    info = {"api": api, "user": user, "username": username, "secrets": [first, later, secret, *list(api.cookies.values())]}
    yield info
    admin.post(f"/api/v1/users/{user['id']}/disable")           # best effort: the operator never outlives the run


@pytest.fixture(scope="module")
def run(cfg):
    return {}                                                   # results handed from the scan test to the later checks


def test_01_administrator_is_fully_authenticated(admin):
    me = admin.get("/api/v1/auth/me").data
    assert me["state"] == "authenticated" and "administrator" in me["roles"]
    assert {"users.manage", "audit.read", "scans.launch", "settings.manage"} <= set(me["permissions"])


def test_02_wrong_password_and_unknown_user_look_the_same(cfg):
    api = new_client(cfg)
    a = api.post("/api/v1/auth/login", {"username": "e2e-nobody-" + secrets.token_hex(4), "password": secrets.token_urlsafe(16)})
    b = api.post("/api/v1/auth/login", {"username": "aspm-e2e-admin", "password": secrets.token_urlsafe(16)})     # at most two failures in a run: no lockout
    assert a.status == b.status == 401
    assert a.error["message"] == b.error["message"] and a.error["code"] == b.error["code"] == "UNAUTHENTICATED"


def test_03_operator_was_forced_through_password_change_and_enrolment(operator):
    me = operator["api"].get("/api/v1/auth/me").data
    assert me["state"] == "authenticated" and me["roles"] == ["operator"]
    assert "scans.launch" in me["permissions"]
    assert not ({"users.manage", "audit.read", "settings.manage", "roles.manage"} & set(me["permissions"]))


def test_04_operator_is_kept_out_of_administration(operator):
    api, me = operator["api"], operator["user"]
    body = {"username": "e2e-x-" + secrets.token_hex(3), "display_name": "x", "initial_password": secrets.token_urlsafe(18), "roles": ["viewer"]}
    assert api.post("/api/v1/users", body).status == 403
    assert api.get("/api/v1/audit").status == 403
    assert api.patch("/api/v1/settings", {"session_idle_minutes": 20}).status == 403
    assert api.patch(f"/api/v1/users/{me['id']}", {"roles": ["administrator"]}).status == 403, "an operator must not be able to grant themselves a role"


def test_05_write_without_the_csrf_header_is_refused(operator):
    r = operator["api"].post("/api/v1/auth/logout", csrf=False)
    assert r.status == 403 and r.error["code"] == "FORBIDDEN"
    assert operator["api"].get("/api/v1/auth/me").status == 200, "a refused request must not end the session"


def test_06_operator_launches_an_authorised_scan(cfg, operator, run):
    if not cfg.can_scan:
        pytest.skip("no authorised test asset configured: set ASPM_E2E_ASSET, ASPM_E2E_SCANNER and ASPM_E2E_PROFILE (docs/ops/RUNBOOK.md, 'End-to-end test')")
    api = operator["api"]
    tools = api.get("/api/v1/scans/tools")
    assert tools.status == 200, "scan tools: " + brief(tools)
    t = [x for x in tools.data if x["tool"] == cfg.scanner]
    assert t, f"scanner {cfg.scanner!r} is not offered by this installation"
    assert cfg.profile in [p["name"] for p in t[0]["profiles"]], f"profile {cfg.profile!r} is not a profile of {cfg.scanner!r}"
    body = {"asset_id": cfg.asset, "scanner": cfg.scanner, "profile": cfg.profile}
    if cfg.target:
        body["target"] = cfg.target
    r = api.post("/api/v1/scans", body)
    assert r.status == 202, "launch: " + brief(r)
    scan = r.data
    assert scan["id"].startswith(("req-", "run-")) and scan["asset_id"] == cfg.asset
    run["scan_id"] = scan["id"]


def test_07_progress_arrives_live_over_sse_and_can_be_resumed(cfg, operator, run):
    if "scan_id" not in run:
        pytest.skip("no scan was launched")
    api, sid = operator["api"], run["scan_id"]
    events = list(api.sse(f"/api/v1/jobs/{sid}/events", overall_timeout=cfg.scan_timeout, stop_after=lambda d: d["event_type"] in TERMINAL))
    assert events, "the stream delivered nothing"
    seqs = [d["sequence"] for _, d, _ in events]
    assert seqs == sorted(set(seqs)), "sequences must strictly increase"
    for ev_id, d, _ in events:
        assert set(d) >= {"event_id", "event_type", "occurred_at", "job_id", "sequence", "data"}
        assert d["job_id"] == sid and d["event_type"] in EVENT_TYPES and ev_id == str(d["sequence"])
    last = events[-1][1]
    assert last["event_type"] == "scan.completed", f"the scan ended with {last['event_type']}"
    if events[-1][2] > 3:                                         # a scan that lasted: events must not all arrive at the end (that would be buffering)
        assert events[0][2] < events[-1][2] - 1, "the first event arrived together with the last one: the stream is being buffered"
    run["events"] = len(events)
    first = seqs[0]
    resumed = list(api.sse(f"/api/v1/jobs/{sid}/events", last_event_id=first, overall_timeout=60, stop_after=lambda d: d["event_type"] in TERMINAL))
    rs = [d["sequence"] for _, d, _ in resumed]
    assert rs and min(rs) > first and rs[-1] == seqs[-1], "resuming with Last-Event-ID must continue after that event, without repeats"


def test_08_scan_record_and_log_are_readable(operator, run):
    if "scan_id" not in run:
        pytest.skip("no scan was launched")
    api = operator["api"]
    r = api.get(f"/api/v1/scans/{run['scan_id']}")
    assert r.status == 200 and r.data["status"] == "completed"
    assert api.get(f"/api/v1/scans/{run['scan_id']}/logs").status == 200


def test_09_findings_appear(cfg, operator, run):
    if "scan_id" not in run:
        pytest.skip("no scan was launched")
    import time
    api, deadline, n = operator["api"], time.monotonic() + 120, 0
    while time.monotonic() < deadline:
        r = api.get(f"/api/v1/findings?asset={cfg.asset}&page_size=50")
        assert r.status == 200, "findings: " + brief(r)
        assert isinstance(r.data, list)
        n = len(r.data)
        if n or not cfg.expect_findings:
            break
        time.sleep(5)
    if cfg.expect_findings:
        assert n >= 1, "no finding appeared for the scanned asset within 2 minutes of the scan completing (ASPM_E2E_EXPECT_FINDINGS=0 if the target has none)"


def test_10_administrator_reads_the_audit_trail(cfg, admin, operator, run):
    uid, name = operator["user"]["id"], operator["username"]
    r = admin.get(f"/api/v1/audit?actor_id={uid}&page_size=200")
    assert r.status == 200, "audit: " + brief(r)
    mine = {(e["action"], e["outcome"]) for e in r.data}
    assert ("auth.login", "success") in mine and ("auth.mfa.enroll", "success") in mine
    assert ("authz.check", "denied") in mine, "the operator's refused attempts must be in the audit trail"
    if "scan_id" in run:
        assert ("scan.request", "success") in mine
        assert any(e["action"] == "scan.request" and e["resource_id"] == run["scan_id"] for e in r.data)
    for e in r.data:
        assert set(e) >= {"id", "occurred_at", "actor_id", "actor_username", "action", "resource_type", "resource_id", "outcome", "request_id", "source_ip", "metadata"}
        assert e["request_id"] and e["actor_username"] == name
    created = admin.get("/api/v1/audit?action=user.create&page_size=200").data
    assert any(e["resource_id"] == uid and e["outcome"] == "success" for e in created), "the creation of the operator must be audited"
    # no secret of this run may be in the trail: not a password, a TOTP secret, a session or CSRF value
    blob = json.dumps(admin.get("/api/v1/audit?page_size=200").data) + json.dumps(r.data)
    for s in operator["secrets"]:
        assert s and s not in blob, "a secret value reached the audit trail"


def test_11_audit_has_no_write_route(admin):
    for method in ("post", "put", "patch", "delete"):
        assert getattr(admin, method)("/api/v1/audit").status in (404, 405), method


def test_12_disabling_the_operator_ends_their_session(admin, operator):
    r = admin.post(f"/api/v1/users/{operator['user']['id']}/disable")
    assert r.status == 200, "disable: " + brief(r)
    assert operator["api"].get("/api/v1/auth/me").status == 401

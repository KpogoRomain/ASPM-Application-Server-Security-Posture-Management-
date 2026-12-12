"""OC-1 step 3: shared request validation, ZAP/GVM authorization, request storage and the daemon poller."""
import os
import threading
from datetime import date, datetime, timedelta, timezone

import pytest

import aspm.scheduler as scheduler_mod
from aspm.assets import build_assets, read_assets_json, write_assets_json
from aspm.dojo import DojoError
from aspm.gate import GateError
from aspm.render import RenderError
from aspm.scan_requests import (RequestRejected, create_request, find_active_duplicate,
                                validate_scan_request)
from aspm.state import (append_event, connect, get_run, insert_run, list_events, now_iso,
                        prune_runs)
from conftest import PTYPES, product
from test_scheduler import APP_DESC, app, cfg, make   # noqa: F401  (cfg is a fixture)

TODAY = date(2026, 12, 4)
ZAP_DESC = ("---aspm---\npreprod_url: https://p.example.com\n"
            "authorization:\n  ref: SEC-42\n  expires: 2099-12-31\n---end---")


def assets_for(cfg, manifests, *products):
    return build_assets(list(products), PTYPES, manifests, cfg)


def check(assets, manifests, **kw):
    kw.setdefault("today", TODAY)
    return validate_scan_request(assets, manifests, **kw)


def rejected(assets, manifests, **kw):
    with pytest.raises(RequestRejected) as ei:
        check(assets, manifests, **kw)
    return ei.value


def zap_product(desc=ZAP_DESC, tags=("kind:app", "scan:zap")):
    return product(2, "zapapp", list(tags), desc)


# ------------------------------------------------------------ pure validation

def test_valid_request_resolves_target_and_environment(cfg, manifests):          # noqa: F811
    a = assets_for(cfg, manifests, app())
    v = check(a, manifests, asset="app", tool="nuclei", profile="passive")
    assert (v.target, v.env) == ("https://a.example.com", "prod")
    v = check(a, manifests, asset="app", tool="nuclei", profile="standard")
    assert (v.target, v.env) == ("https://a-preprod.example.com", "preprod")     # derived, never supplied


def test_unknown_asset_tool_and_profile(cfg, manifests):                         # noqa: F811
    a = assets_for(cfg, manifests, app())
    assert rejected(a, manifests, asset="nope", tool="nuclei", profile="passive").code == "ASSET_NOT_FOUND"
    assert rejected(a, manifests, asset="app", tool="nmap", profile="x").code == "TOOL_UNKNOWN"
    assert rejected(a, manifests, asset="app", tool="nuclei", profile="aggressive").code == "PROFILE_NOT_ALLOWED"


def test_deep_scan_is_not_possible_against_a_production_only_asset(cfg, manifests):      # noqa: F811
    prod_only = product(1, "prodonly", ["kind:app", "scan:nuclei"],
                        "---aspm---\nprod_url: https://a.example.com\n---end---")
    a = assets_for(cfg, manifests, prod_only)
    e = rejected(a, manifests, asset="prodonly", tool="nuclei", profile="standard")
    assert e.code == "PROFILE_NOT_ALLOWED" and e.choices == ["passive"]


def test_zap_on_an_asset_with_only_a_production_url_is_refused(cfg, manifests):          # noqa: F811
    """The existing asset rules already make this asset invalid, so nothing can be requested."""
    bad = product(1, "prodzap", ["kind:app", "scan:zap"],
                  "---aspm---\nprod_url: https://a.example.com\nauthorization: {ref: X, expires: 2099-01-01}\n---end---")
    a = assets_for(cfg, manifests, bad)
    prof = next(iter(manifests["zap"].profiles))
    assert rejected(a, manifests, asset="prodzap", tool="zap", profile=prof).code in (
        "ASSET_INVALID", "TOOL_NOT_ENABLED")


def test_tool_not_enabled_by_tags(cfg, manifests):                               # noqa: F811
    a = assets_for(cfg, manifests, app(tags=("kind:app", "scan:trivy")))
    assert rejected(a, manifests, asset="app", tool="nuclei", profile="passive").code == "TOOL_NOT_ENABLED"


def test_paused_and_invalid_assets(cfg, manifests):                              # noqa: F811
    a = assets_for(cfg, manifests, app(tags=("kind:app", "scan:nuclei", "scan:off")))
    assert rejected(a, manifests, asset="app", tool="nuclei", profile="passive").code == "ASSET_PAUSED"
    bad = assets_for(cfg, manifests, app(desc="---aspm---\nprod_url: not-a-url\n---end---"))
    assert rejected(bad, manifests, asset="app", tool="nuclei", profile="passive").code == "ASSET_INVALID"


def test_target_must_be_one_of_the_assets_own(cfg, manifests):                   # noqa: F811
    a = assets_for(cfg, manifests, app())
    assert rejected(a, manifests, asset="app", tool="nuclei", profile="passive",
                    target="https://evil.example.org").code == "TARGET_INVALID"
    for hostile in ("https://a.example.com; rm -rf /", "$(id)", "https://a.example.com\n--flag"):
        assert rejected(a, manifests, asset="app", tool="nuclei", profile="passive",
                        target=hostile).code == "TARGET_INVALID"


def test_several_targets_require_a_choice(cfg, manifests):                       # noqa: F811
    two = product(1, "multi", ["kind:app", "scan:trivy"],
                  "---aspm---\nimages: [nginx:1.25-alpine, redis:7-alpine]\n---end---")
    a = assets_for(cfg, manifests, two)
    e = rejected(a, manifests, asset="multi", tool="trivy", profile="image")
    assert e.code == "TARGET_REQUIRED" and set(e.choices) == {"nginx:1.25-alpine", "redis:7-alpine"}
    assert check(a, manifests, asset="multi", tool="trivy", profile="image",
                 target="redis:7-alpine").target == "redis:7-alpine"


# --------------------------------------------------- ZAP / GVM authorization

def test_zap_needs_a_valid_authorization(cfg, manifests):                        # noqa: F811
    ok = assets_for(cfg, manifests, zap_product())
    v = check(ok, manifests, asset="zapapp", tool="zap", profile=next(iter(manifests["zap"].profiles)))
    assert v.env == "preprod"

    none = assets_for(cfg, manifests, zap_product("---aspm---\npreprod_url: https://p.example.com\n---end---"))
    prof = next(iter(manifests["zap"].profiles))
    assert rejected(none, manifests, asset="zapapp", tool="zap", profile=prof).code == "AUTHORIZATION_REQUIRED"

    old = assets_for(cfg, manifests, zap_product(ZAP_DESC.replace("2099-12-31", "2026-12-03")))
    assert rejected(old, manifests, asset="zapapp", tool="zap", profile=prof).code == "AUTHORIZATION_EXPIRED"

    last_day = assets_for(cfg, manifests, zap_product(ZAP_DESC.replace("2099-12-31", "2026-12-04")))
    assert check(last_day, manifests, asset="zapapp", tool="zap", profile=prof).asset.name == "zapapp"


def test_authorization_is_not_needed_for_other_tools(cfg, manifests):            # noqa: F811
    a = assets_for(cfg, manifests, app())
    assert check(a, manifests, asset="app", tool="nuclei", profile="passive")
    assert check(a, manifests, asset="app", tool="trivy", profile="image", target="nginx:1.25-alpine")


@pytest.mark.parametrize("block", [
    "authorization: yes",
    "authorization: {ref: '', expires: 2099-01-01}",
    "authorization: {ref: SEC-1}",
    "authorization: {ref: SEC-1, expires: someday}",
])
def test_malformed_authorization_is_ignored_with_a_warning_not_an_invalid_asset(cfg, manifests, block):   # noqa: F811
    a = assets_for(cfg, manifests, zap_product(f"---aspm---\npreprod_url: https://p.example.com\n{block}\n---end---"))[0]
    assert a.authorization is None and a.errors == []
    assert any("authorization" in w for w in a.warnings)


def test_authorization_parsed_and_survives_the_assets_cache(cfg, manifests):    # noqa: F811
    a = assets_for(cfg, manifests, zap_product())
    assert a[0].authorization == {"ref": "SEC-42", "expires": "2099-12-31"}
    assert not any("unknown key" in w for w in a[0].warnings)
    write_assets_json(cfg.assets_file, a)
    assert read_assets_json(cfg.assets_file)[1][0].authorization == {"ref": "SEC-42", "expires": "2099-12-31"}


def test_old_assets_json_without_the_field_still_loads(cfg, manifests):          # noqa: F811
    a = assets_for(cfg, manifests, app())
    write_assets_json(cfg.assets_file, a)
    text = cfg.assets_file.read_text().replace('"authorization": null,', "")
    cfg.assets_file.write_text(text)
    assert read_assets_json(cfg.assets_file)[1][0].authorization is None


# ------------------------------------------------------------ request storage

def req(conn, a, manifests, **kw):
    base = dict(asset="app", tool="nuclei", profile="passive", target=None,
                requested_by="user-1", api_request_id="rid-1", today=TODAY)
    base.update(kw)
    return create_request(conn, a, manifests, **base)


def test_create_request_stores_row_and_first_event(cfg, manifests):              # noqa: F811
    conn = connect(cfg.state_db)
    a = assets_for(cfg, manifests, app())
    r = req(conn, a, manifests)
    assert (r["status"], r["target"], r["requested_by"], r["api_request_id"]) == (
        "requested", "https://a.example.com", "user-1", "rid-1")
    ev = list_events(conn, f"req-{r['id']}")
    assert [e["event_type"] for e in ev] == ["scan.requested"]
    assert ev[0]["data"]["environment"] == "prod"


def test_invalid_request_stores_nothing(cfg, manifests):                         # noqa: F811
    conn = connect(cfg.state_db)
    a = assets_for(cfg, manifests, app())
    with pytest.raises(RequestRejected):
        req(conn, a, manifests, profile="aggressive")
    assert conn.execute("SELECT COUNT(*) FROM scan_requests").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM run_events").fetchone()[0] == 0


def test_duplicate_requests_are_refused(cfg, manifests):                         # noqa: F811
    conn = connect(cfg.state_db)
    a = assets_for(cfg, manifests, app())
    first = req(conn, a, manifests)
    with pytest.raises(RequestRejected) as ei:
        req(conn, a, manifests)
    assert ei.value.code == "DUPLICATE" and f"req-{first['id']}" in ei.value.message
    req(conn, a, manifests, tool="trivy", profile="image", target="nginx:1.25-alpine")   # different scan: fine


def test_a_running_scan_blocks_a_duplicate_request(cfg, manifests):              # noqa: F811
    conn = connect(cfg.state_db)
    a = assets_for(cfg, manifests, app())
    rid = insert_run(conn, asset="app", tool="nuclei", profile="passive", env="prod",
                     target="https://a.example.com", status="running", started=now_iso())
    with pytest.raises(RequestRejected) as ei:
        req(conn, a, manifests)
    assert ei.value.code == "DUPLICATE" and f"run-{rid}" in ei.value.message


def test_finished_requests_do_not_block_new_ones(cfg, manifests):                # noqa: F811
    conn = connect(cfg.state_db)
    a = assets_for(cfg, manifests, app())
    first = req(conn, a, manifests)
    conn.execute("UPDATE scan_requests SET status='claimed', run_id=NULL WHERE id=?", (first["id"],))
    assert find_active_duplicate(conn, check(a, manifests, asset="app", tool="nuclei", profile="passive"))
    conn.execute("UPDATE scan_requests SET status='rejected' WHERE id=?", (first["id"],))
    conn.commit()
    req(conn, a, manifests)


# ---------------------------------------------------------------- the poller

def events(s, req_id):
    return list_events(s.conn, f"req-{req_id}")


def setup_poller(cfg, manifests, products=None, **kw):                            # noqa: F811
    s, sv, holder, assets = make(cfg, manifests, products or [app()], **kw)
    sv.sync_assets(s.conn)                       # writes assets.json, as the daemon's sync does
    return s, sv, assets


def test_poller_runs_a_request_through_the_pipeline(cfg, manifests):             # noqa: F811
    s, sv, assets = setup_poller(cfg, manifests)
    r = req(s.conn, assets, manifests)
    out = s.poll_requests()
    assert out["started"] == [r["id"]]
    row = s.conn.execute("SELECT * FROM scan_requests WHERE id=?", (r["id"],)).fetchone()
    run = get_run(s.conn, row["run_id"])
    assert (row["status"], run["status"], run["trigger_kind"], run["request_id"]) == (
        "claimed", "success", "api", r["id"])
    ev = events(s, r["id"])
    assert [e["sequence"] for e in ev] == list(range(1, len(ev) + 1))
    assert ev[0]["event_type"] == "scan.requested" and ev[-1]["event_type"] == "scan.completed"
    assert "initializing" in [e["data"].get("stage") for e in ev]


def test_poller_never_forces_the_gate(cfg, manifests, monkeypatch):              # noqa: F811
    s, sv, assets = setup_poller(cfg, manifests)
    seen = {}

    def fake_execute(**kw):
        seen.update(kw)
        raise GateError("busy")
    monkeypatch.setattr(scheduler_mod, "execute_job", fake_execute)
    req(s.conn, assets, manifests)
    s.poll_requests()
    assert not seen.get("force") and seen["trigger"] == "api" and seen["attempt"] == 1


def test_busy_gate_queues_once_then_runs_when_free(cfg, manifests):              # noqa: F811
    s, sv, assets = setup_poller(cfg, manifests)
    for i in range(2):                           # global limit is 2: both slots taken
        insert_run(s.conn, asset=f"x{i}", tool="trivy", profile="image", env="prod", target=f"t{i}",
                   status="running", started=now_iso())
    r = req(s.conn, assets, manifests)
    assert s.poll_requests()["queued"] == 1 and s.poll_requests()["queued"] == 1
    row = s.conn.execute("SELECT status, queue_reason FROM scan_requests").fetchone()
    assert row["status"] == "queued" and "concurrency" in row["queue_reason"]
    assert [e["event_type"] for e in events(s, r["id"])].count("scan.queued") == 1     # no event spam
    s.conn.execute("UPDATE runs SET status='success', finished=? WHERE status='running'", (now_iso(),))
    s.conn.commit()
    assert s.poll_requests()["started"] == [r["id"]]


def test_a_queued_request_does_not_block_a_later_one(cfg, manifests):            # noqa: F811
    conc = cfg.concurrency.model_copy(update={"global_": 3, "per_tool": {"zap": 1, "gvm": 1, "nuclei": 1}})
    own = cfg.model_copy(update={"concurrency": conc})                        # a copy: never mutate shared settings
    s, sv, assets = setup_poller(own, manifests)
    insert_run(s.conn, asset="y", tool="nuclei", profile="passive", env="prod", target="u",
               status="running", started=now_iso())                         # the single nuclei slot is taken
    first = req(s.conn, assets, manifests)                                    # nuclei: refused (per-tool limit)
    second = req(s.conn, assets, manifests, tool="trivy", profile="image", target="nginx:1.25-alpine")
    out = s.poll_requests()
    assert out["started"] == [second["id"]] and out["queued"] == 1
    assert s.conn.execute("SELECT status FROM scan_requests WHERE id=?", (first["id"],)).fetchone()[0] == "queued"


def test_same_scan_already_running_waits(cfg, manifests):                        # noqa: F811
    s, sv, assets = setup_poller(cfg, manifests)
    r = req(s.conn, assets, manifests)
    insert_run(s.conn, asset="app", tool="nuclei", profile="passive", env="prod",
               target="https://a.example.com", status="running", started=now_iso())
    assert s.poll_requests()["queued"] == 1
    assert "already running" in s.conn.execute("SELECT queue_reason FROM scan_requests").fetchone()[0]


def test_request_is_revalidated_by_the_daemon(cfg, manifests):                   # noqa: F811
    """The asset was paused after the API accepted the request: the daemon must refuse it."""
    s, sv, assets = setup_poller(cfg, manifests)
    r = req(s.conn, assets, manifests)
    paused = assets_for(cfg, manifests, app(tags=("kind:app", "scan:nuclei", "scan:off")))
    write_assets_json(cfg.assets_file, paused)
    later = cfg.assets_file.stat().st_mtime + 10
    os.utime(cfg.assets_file, (later, later))
    assert s.poll_requests()["rejected"] == 1
    row = s.conn.execute("SELECT status, error FROM scan_requests").fetchone()
    assert row["status"] == "rejected" and "paused" in row["error"]
    last = events(s, r["id"])[-1]
    assert last["event_type"] == "scan.failed"
    assert (last["data"]["error_code"], last["data"]["reason"]) == ("REJECTED", "ASSET_PAUSED")
    assert s.conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 0


def test_expired_requests_are_closed(cfg, manifests):                            # noqa: F811
    s, sv, assets = setup_poller(cfg, manifests, now=datetime.now(timezone.utc) + timedelta(hours=25))
    r = req(s.conn, assets, manifests)
    out = s.poll_requests()
    assert out["expired"] == 1 and out["started"] == []
    assert s.conn.execute("SELECT status FROM scan_requests").fetchone()[0] == "expired"
    last = events(s, r["id"])[-1]
    assert (last["event_type"], last["data"]["error_code"], last["data"]["stage"]) == (
        "scan.failed", "EXPIRED", "requested")


def test_unreadable_assets_file_leaves_requests_waiting(cfg, manifests):         # noqa: F811
    s, sv, assets = setup_poller(cfg, manifests)
    r = req(s.conn, assets, manifests)
    cfg.assets_file.write_text("{ not json")
    later = cfg.assets_file.stat().st_mtime + 10
    os.utime(cfg.assets_file, (later, later))
    assert s.poll_requests()["started"] == []
    assert s.conn.execute("SELECT status FROM scan_requests").fetchone()[0] == "requested"


def test_dojo_unavailable_requeues_instead_of_losing_the_request(cfg, manifests, monkeypatch):   # noqa: F811
    s, sv, assets = setup_poller(cfg, manifests)
    r = req(s.conn, assets, manifests)

    def broken():
        raise DojoError("token invalid")
    monkeypatch.setattr(sv, "dojo", broken)
    s.poll_requests()
    row = s.conn.execute("SELECT status, queue_reason FROM scan_requests").fetchone()
    assert row["status"] == "queued" and "DefectDojo unavailable" in row["queue_reason"]
    assert s.conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 0
    monkeypatch.undo()
    assert s.poll_requests()["started"] == [r["id"]]                              # recovers on its own


def test_gate_race_inside_the_pipeline_requeues(cfg, manifests, monkeypatch):    # noqa: F811
    s, sv, assets = setup_poller(cfg, manifests)
    r = req(s.conn, assets, manifests)
    monkeypatch.setattr(scheduler_mod, "execute_job", lambda **kw: (_ for _ in ()).throw(GateError("race")))
    s.poll_requests()
    assert s.conn.execute("SELECT status, queue_reason FROM scan_requests").fetchone()[:] == ("queued", "race")


def test_render_error_rejects_and_crash_closes_the_request(cfg, manifests, monkeypatch):    # noqa: F811
    s, sv, assets = setup_poller(cfg, manifests)
    a = req(s.conn, assets, manifests)
    monkeypatch.setattr(scheduler_mod, "execute_job", lambda **kw: (_ for _ in ()).throw(RenderError("bad plan")))
    s.poll_requests()
    assert s.conn.execute("SELECT status FROM scan_requests WHERE id=?", (a["id"],)).fetchone()[0] == "rejected"
    b = req(s.conn, assets, manifests)
    monkeypatch.setattr(scheduler_mod, "execute_job", lambda **kw: (_ for _ in ()).throw(RuntimeError("boom")))
    s.poll_requests()                                                             # must not raise
    row = s.conn.execute("SELECT status, error FROM scan_requests WHERE id=?", (b["id"],)).fetchone()
    assert row["status"] == "rejected" and "boom" in row["error"]
    assert events(s, b["id"])[-1]["data"]["reason"] == "UNEXPECTED"


def test_requests_run_in_worker_threads_too(cfg, manifests):                     # noqa: F811
    s, sv, assets = setup_poller(cfg, manifests, inline=False)
    try:
        a = req(s.conn, assets, manifests)
        b = req(s.conn, assets, manifests, tool="trivy", profile="image", target="nginx:1.25-alpine")
        assert sorted(s.poll_requests()["started"]) == sorted([a["id"], b["id"]])
        assert s.wait_idle(30)
        rows = s.conn.execute("SELECT status, run_id FROM scan_requests").fetchall()
        assert all(r["status"] == "claimed" and r["run_id"] for r in rows)
        assert {get_run(s.conn, r["run_id"])["status"] for r in rows} == {"success"}
    finally:
        s.close(wait_s=30)


def test_daemon_loop_polls_requests_and_ticks_first(cfg, manifests):             # noqa: F811
    s, sv, assets = setup_poller(cfg, manifests)
    calls = {"tick": 0, "poll": 0}
    stop = threading.Event()
    s.tick = lambda: calls.__setitem__("tick", calls["tick"] + 1) or {"started": [], "system": [], "waiting": 0}

    def poll():
        calls["poll"] += 1
        stop.set()
        return {"started": [], "queued": 0, "rejected": 0, "expired": 0}
    s.poll_requests = poll
    s.run_forever(stop)
    assert calls == {"tick": 1, "poll": 1}


def test_daemon_loop_survives_a_failing_poll(cfg, manifests):                    # noqa: F811
    s, sv, assets = setup_poller(cfg, manifests)
    stop = threading.Event()
    s.tick = lambda: {"started": [], "system": [], "waiting": 0}

    def poll():
        stop.set()
        raise RuntimeError("db hiccup")
    s.poll_requests = poll
    s.run_forever(stop)                                                           # returns normally


# ------------------------------------------------- pipeline hook and retention

def test_on_claim_gets_the_run_id_and_cannot_break_the_scan(cfg, manifests):     # noqa: F811
    from aspm.config import Secrets
    from aspm.pipeline import execute_job
    from fakes import FakeDojo, FakeRunner
    a = assets_for(cfg, manifests, app())[0]
    conn = connect(cfg.state_db)
    got = []
    base = dict(settings=cfg, conn=conn, secrets=Secrets(None), asset=a, manifest=manifests["nuclei"],
                profile_name="passive", target="https://a.example.com", runner=FakeRunner(), dojo=FakeDojo())
    res = execute_job(on_claim=got.append, **base)
    assert got == [res.run_id]
    res2 = execute_job(on_claim=lambda rid: 1 / 0, **base)
    assert res2.status == "success"


def test_retention_prunes_finished_requests_and_old_events_only(cfg, manifests):   # noqa: F811
    conn = connect(cfg.state_db)
    old = (datetime.now(timezone.utc) - timedelta(days=400)).isoformat(timespec="seconds")
    for status in ("claimed", "rejected", "expired", "requested", "queued"):
        conn.execute("INSERT INTO scan_requests(asset,tool,profile,target,status,created_at,updated_at) "
                     "VALUES('a','nuclei','passive','t',?,?,?)", (status, old, old))
    conn.execute("INSERT INTO run_events(scan_key,seq,at,type) VALUES('req-1',1,?, 'x')", (old,))
    append_event(conn, "req-2", "fresh")
    conn.commit()
    prune_runs(conn, 180)
    left = sorted(r[0] for r in conn.execute("SELECT status FROM scan_requests"))
    assert left == ["queued", "requested"]                                        # waiting ones are kept
    assert [r[0] for r in conn.execute("SELECT scan_key FROM run_events")] == ["req-2"]


def test_editing_an_asset_keeps_its_authorization(cfg, manifests):               # noqa: F811
    """`aspm assets edit` rewrites the ---aspm--- block in Dojo: it must not drop the new key."""
    import aspm.asset_admin as A
    desc = ZAP_DESC
    text, data, errs = A.split_description(desc)
    assert not errs
    new_data, errs = A.apply_edits(data, preprod_url="https://p2.example.com")
    assert not errs and new_data["authorization"]["ref"] == "SEC-42"
    rebuilt = A.compose_description(text, new_data)
    a = build_assets([product(2, "zapapp", ["kind:app", "scan:zap"], rebuilt)], PTYPES, manifests, cfg)[0]
    assert a.authorization == {"ref": "SEC-42", "expires": "2099-12-31"}
    assert a.targets["preprod_url"] == "https://p2.example.com" and a.errors == []

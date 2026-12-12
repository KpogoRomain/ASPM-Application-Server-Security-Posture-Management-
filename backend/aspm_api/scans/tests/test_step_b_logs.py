"""Step B: GET /scans/{id}/logs: offsets, redaction, retention, path safety."""
import base64
import os
from datetime import date, timedelta
from urllib.parse import quote

import pytest

from aspm.state import insert_run, now_iso, update_run

from aspm_api.scans.logs import read_chunk, resolve_log_path
from aspm_api.scans.redaction import Redactor
from .conftest import SECRETS, find_contract_file
from .test_step_a1_contract import validate
from .test_step_a_mapping import new_request, start_run

T0, T1 = SECRETS


def make_scan(conn, runs_dir, content=b"", finished=False, started=None, write=True, raw_path=None):
    d = runs_dir / "20261206" / "billing-portal" / "nuclei-passive"
    d.mkdir(parents=True, exist_ok=True)
    if write:
        (d / "run.log").write_bytes(content)
    req = new_request(conn, api_request_id=os.urandom(4).hex())
    rid = start_run(conn, req, raw_path=raw_path or str(d), started=started or now_iso())
    if finished:
        update_run(conn, rid, status="success", finished=now_iso())
    return f"req-{req['id']}", d


def logs(client, sid, offset=None):
    return client.get(f"/api/v1/scans/{sid}/logs" + (f"?offset={offset}" if offset is not None else ""))


def read_all(client, sid, limit=200):
    out, off = "", 0
    for _ in range(limit):
        body = logs(client, sid, off).json()["data"]
        out += body["text"]
        if body["next_offset"] == off and not body["text"]:
            break
        off = body["next_offset"]
        if body["complete"]:
            break
    return out, off


# ---------------------------------------------------------------- reading

def test_first_chunk_and_contract_shape(client, conn, runs_dir):
    sid, _ = make_scan(conn, runs_dir, b"# run 1\nline two\n")
    r = logs(client, sid)
    assert r.status_code == 200
    validate(r.json(), "ScanLogChunkResponse")
    assert r.json()["data"] == {"text": "# run 1\nline two\n", "next_offset": 17, "complete": False}


def test_complete_only_when_finished_and_fully_read(client, conn, runs_dir):
    sid, d = make_scan(conn, runs_dir, b"a\nb\n", finished=True)
    assert logs(client, sid).json()["data"] == {"text": "a\nb\n", "next_offset": 4, "complete": True}
    assert logs(client, sid, 4).json()["data"] == {"text": "", "next_offset": 4, "complete": True}
    assert logs(client, sid, 2).json()["data"]["text"] == "b\n"


def test_a_running_scan_holds_back_the_unfinished_last_line(client, conn, runs_dir):
    sid, d = make_scan(conn, runs_dir, b"done line\npart")
    assert logs(client, sid).json()["data"] == {"text": "done line\n", "next_offset": 10, "complete": False}
    assert logs(client, sid, 10).json()["data"]["text"] == ""
    (d / "run.log").write_bytes(b"done line\npartial line\n")
    assert logs(client, sid, 10).json()["data"]["text"] == "partial line\n"


def test_a_finished_scan_returns_the_unterminated_last_line(client, conn, runs_dir):
    sid, _ = make_scan(conn, runs_dir, b"x\nlast", finished=True)
    assert logs(client, sid).json()["data"] == {"text": "x\nlast", "next_offset": 6, "complete": True}


def test_polling_with_next_offset_rebuilds_a_large_file(client, conn, runs_dir):
    lines = [f"line {i:06d} " + "x" * 80 + "\n" for i in range(4000)]          # ~370 KB: several 64 KB chunks
    sid, _ = make_scan(conn, runs_dir, "".join(lines).encode(), finished=True)
    text, off = read_all(client, sid)
    assert text == "".join(lines) and off == len(text.encode())


def test_offset_past_the_end_is_resynchronised(client, conn, runs_dir):
    sid, _ = make_scan(conn, runs_dir, b"abc\n", finished=True)
    assert logs(client, sid, 9999).json()["data"] == {"text": "", "next_offset": 4, "complete": True}


@pytest.mark.parametrize("qs", ["offset=-1", "offset=abc", "offset=1.5", "x=1", "offset=1&x=1"])
def test_bad_parameters(client, conn, runs_dir, qs):
    sid, _ = make_scan(conn, runs_dir, b"a\n")
    r = client.get(f"/api/v1/scans/{sid}/logs?{qs}")
    assert r.status_code == 422 and r.json()["error"]["code"] == "VALIDATION_ERROR"


def test_chunks_never_split_a_utf8_character(tmp_path):
    p = tmp_path / "run.log"
    data = ("é" * 50 + "\n" + "日本語" * 40).encode()
    p.write_bytes(data)
    for size in (7, 9, 11, 64):
        out, off = "", 0
        for _ in range(500):
            c = read_chunk(p, off, True, lambda t: t, chunk_bytes=size)
            out += c["text"]
            if c["complete"]:
                break
            assert c["next_offset"] > off
            off = c["next_offset"]
        assert out == data.decode() and "\ufffd" not in out, size


def test_invalid_bytes_do_not_crash(client, conn, runs_dir):
    sid, _ = make_scan(conn, runs_dir, b"ok \xff\xfe bad\n", finished=True)
    d = logs(client, sid).json()["data"]
    assert d["text"].startswith("ok ") and d["complete"] is True


# ---------------------------------------------------------------- redaction

def test_known_secret_values_and_token_patterns_are_masked(client, conn, runs_dir):
    content = (f"dojo token {T0}\n"
               f"password is {T1}\n"
               f"url-encoded {quote(T0 + '/x', safe='')} and {quote(T1 + '+&', safe='')}\n"
               f"b64 {base64.b64encode(T0.encode()).decode()}\n"
               "Authorization: Bearer abcdefghijklmnop12345\n"
               "token=zzzzzzzzzzzz\n"
               "https://admin:pa55w0rdZ@dojo.local/api\n"
               "plain harmless line\n").encode()
    sid, _ = make_scan(conn, runs_dir, content, finished=True)
    text = logs(client, sid).json()["data"]["text"]
    for leaked in (T0, T1, quote(T0 + "/x", safe=""), base64.b64encode(T0.encode()).decode(),
                   "abcdefghijklmnop12345", "zzzzzzzzzzzz", "pa55w0rdZ"):
        assert leaked not in text, leaked
    assert "plain harmless line" in text and "***" in text


def test_a_secret_on_a_chunk_boundary_is_never_leaked(tmp_path):
    p = tmp_path / "run.log"
    pad = "p" * 90
    lines = [f"{pad}{i:03d}\n" for i in range(5)] + [f"here the token {T0} is printed\n"] + ["after\n"]
    p.write_bytes("".join(lines).encode())
    redact = Redactor([T0, T1])
    for size in range(40, 140, 7):
        out, off = "", 0
        for _ in range(500):
            c = read_chunk(p, off, True, redact, chunk_bytes=size)
            out += c["text"]
            if c["complete"]:
                break
            off = c["next_offset"]
        assert T0 not in out and "after" in out, size


def test_redactor_units():
    r = Redactor(["short", "longenough1"])
    assert r("short stays, longenough1 goes") == "short stays, *** goes"
    assert Redactor(lambda: ["rotated-secret-1"])("x rotated-secret-1") == "x ***"
    assert Redactor()(None) is None and Redactor()("") == ""


def test_error_text_of_a_scan_uses_the_known_secrets_too(client, conn, runs_dir):
    from aspm.state import append_event
    sid, _ = make_scan(conn, runs_dir, b"x\n")
    update_run(conn, 1, status="failed", finished=now_iso(), error=f"upload failed with {T0}")
    append_event(conn, sid, "scan.failed", {"status": "failed", "stage": "running", "error_code": "UPSTREAM",
                                            "error": f"upload failed with {T0}"})
    msg = client.get(f"/api/v1/scans/{sid}").json()["data"]["error"]["message"]
    assert T0 not in msg and "***" in msg


# ---------------------------------------------------------------- missing, purged, unsafe

def test_purged_log_is_not_found_with_reason(client, conn, runs_dir):
    old = (date.today() - timedelta(days=30)).isoformat() + "T10:00:00+00:00"
    sid, d = make_scan(conn, runs_dir, b"", finished=True, started=old, write=False)
    r = logs(client, sid)
    assert r.status_code == 404
    e = r.json()["error"]
    assert e["code"] == "NOT_FOUND" and e["details"] == [{"reason": "log_purged"}]
    validate(r.json(), "Error")


def test_recent_finished_scan_without_a_log_is_an_empty_complete_chunk(client, conn, runs_dir):
    sid, _ = make_scan(conn, runs_dir, b"", finished=True, write=False)
    assert logs(client, sid).json()["data"] == {"text": "", "next_offset": 0, "complete": True}


def test_running_scan_whose_log_does_not_exist_yet(client, conn, runs_dir):
    sid, _ = make_scan(conn, runs_dir, b"", write=False)
    assert logs(client, sid).json()["data"] == {"text": "", "next_offset": 0, "complete": False}


def test_a_log_path_outside_the_runs_directory_is_never_read(client, conn, runs_dir, tmp_path):
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (outside / "run.log").write_text(f"secret file {T0}\nroot:x:0:0\n")
    sid, _ = make_scan(conn, runs_dir, b"", finished=True, write=False, raw_path=str(outside))
    d = logs(client, sid).json()["data"]
    assert d["text"] == "" and d["complete"] is True


def test_a_symlinked_log_pointing_outside_is_never_read(client, conn, runs_dir, tmp_path):
    target = tmp_path / "private.txt"
    target.write_text("private data\n")
    sid, d = make_scan(conn, runs_dir, b"", finished=True, write=False)
    os.symlink(target, d / "run.log")
    assert logs(client, sid).json()["data"]["text"] == ""


def test_resolve_log_path_rules(tmp_path):
    runs = tmp_path / "runs"
    (runs / "a").mkdir(parents=True)
    assert resolve_log_path(str(runs / "a"), runs) == (runs / "a" / "run.log").resolve()
    assert resolve_log_path(str(runs / ".." / "x"), runs) is None
    assert resolve_log_path(None, runs) is None and resolve_log_path("", runs) is None


def test_scans_without_a_run(client, conn, runs_dir):
    from aspm.scan_requests import reject_request
    pending = new_request(conn)
    assert logs(client, f"req-{pending['id']}").json()["data"] == {"text": "", "next_offset": 0, "complete": False}
    rej = new_request(conn, asset="prod-only", api_request_id="z")
    reject_request(conn, rej["id"], "ASSET_PAUSED", "paused")
    assert logs(client, f"req-{rej['id']}").json()["data"] == {"text": "", "next_offset": 0, "complete": True}


def test_unknown_scan_and_both_id_forms(client, conn, runs_dir):
    sid, _ = make_scan(conn, runs_dir, b"hello\n", finished=True)
    for bad in ("req-99", "run-99", "nonsense"):
        r = logs(client, bad)
        assert r.status_code == 404 and r.json()["error"]["details"] == []
    assert logs(client, "run-1").json()["data"]["text"] == "hello\n"


def test_logs_need_the_read_permission(app, conn, runs_dir):
    from fastapi import HTTPException
    from fastapi.testclient import TestClient
    from aspm_api.scans import deps

    def deny():
        raise HTTPException(status_code=403, detail="no")
    sid, _ = make_scan(conn, runs_dir, b"hello\n")
    app.dependency_overrides[deps.scans_read] = deny
    assert TestClient(app).get(f"/api/v1/scans/{sid}/logs").status_code == 403


# ---------------------------------------------------------------- step A.1 follow-ups (coordinator fixes)

def test_route_paths_use_the_contract_parameter_names():
    f = find_contract_file("openapi.yaml")
    if f is None:
        pytest.skip("contracts/openapi.yaml not found")
    import yaml
    from aspm_api.scans.router import router
    documented = {(p, m) for p, item in yaml.safe_load(f.read_text())["paths"].items()
                  for m in item if m in ("get", "post", "put", "patch", "delete")}
    mine = {(r.path, m.lower()) for r in router.routes for m in r.methods}
    assert mine <= documented, sorted(mine - documented)
    assert ("/scans/{id}/logs", "get") in mine and ("/scans/{id}", "get") in mine


def test_audit_adapter_uses_the_real_wp3_signature():
    from aspm_api.scans.deps import _FunctionAudit
    calls = []

    def audit_record(action, resource_type, resource_id, outcome, metadata=None):     # aspm_api.security.audit
        calls.append((action, resource_type, resource_id, outcome, metadata))
    _FunctionAudit(audit_record).record("scan.request", "scan", "req-3", "success", {"a": 1})
    assert calls == [("scan.request", "scan", "req-3", "success", {"a": 1})]

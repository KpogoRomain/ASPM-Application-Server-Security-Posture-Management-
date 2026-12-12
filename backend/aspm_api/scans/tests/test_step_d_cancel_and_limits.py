"""Step D: the reserved cancel route (FEATURE_DISABLED) and the 5-streams-per-user cap (429 + Retry-After)."""
import asyncio
import threading
import time

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from aspm_api.scans import deps
from aspm_api.scans.limits import StreamLimiter, limit_from_env
from aspm_api.scans.router import _guarded
from aspm_api.scans.stream import StreamSettings
from .test_step_a1_contract import validate
from .test_step_a_mapping import new_request, start_run
from .test_step_c_events import full_lifecycle, parse, use_settings

USER = "user-uuid-1"


# ---------------------------------------------------------------- cancel

def test_cancel_is_always_feature_disabled(client, conn, audit):
    new_request(conn)
    for sid in ("req-1", "req-999", "run-1", "nonsense"):            # known or unknown: the same answer
        r = client.post(f"/api/v1/scans/{sid}/cancel")
        assert r.status_code == 501, sid
        e = r.json()["error"]
        assert e["code"] == "FEATURE_DISABLED" and e["request_id"] and e["details"] == []
        validate(r.json(), "Error")


def test_cancel_touches_nothing(client, conn, audit):
    new_request(conn)
    start_run(conn, {"id": 1, "asset": "billing-portal", "tool": "nuclei", "profile": "passive", "target": "t"})
    before = [conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in ("scan_requests", "runs", "run_events")]
    status_before = conn.execute("SELECT status FROM runs").fetchone()[0]
    client.post("/api/v1/scans/req-1/cancel")
    assert [conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in ("scan_requests", "runs", "run_events")] == before
    assert conn.execute("SELECT status FROM runs").fetchone()[0] == status_before == "running"
    assert audit.events == []


def test_cancel_needs_no_database(app):
    def boom():
        raise AssertionError("the cancel route must not use the scan service")
    app.dependency_overrides[deps.get_scan_service] = boom
    assert TestClient(app).post("/api/v1/scans/req-1/cancel").status_code == 501


def test_cancel_checks_the_permission_before_answering(app):
    def deny():
        raise HTTPException(status_code=403, detail="no")
    app.dependency_overrides[deps.scans_cancel] = deny
    assert TestClient(app).post("/api/v1/scans/req-1/cancel").status_code == 403


def test_cancel_fails_closed_without_wp3():
    try:
        import aspm_api.security  # noqa: F401
        pytest.skip("WP3 is installed")
    except ImportError:
        pass
    from fastapi import FastAPI
    from aspm_api.scans.router import router
    a = FastAPI()
    a.include_router(router, prefix="/api/v1")
    assert TestClient(a).post("/api/v1/scans/req-1/cancel").status_code == 500


# ---------------------------------------------------------------- limiter units

class Clock:
    def __init__(self):
        self.t = 100.0

    def __call__(self):
        return self.t


def test_limiter_counts_per_user_and_frees_on_release():
    lim = StreamLimiter(2)
    a, b = lim.acquire("u1", 60), lim.acquire("u1", 60)
    assert a and b and lim.acquire("u1", 60) is None and lim.active("u1") == 2
    assert lim.acquire("u2", 60) is not None                          # another user is unaffected
    a()
    a()                                                               # releasing twice frees only one slot
    assert lim.active("u1") == 1 and lim.acquire("u1", 60) is not None
    assert lim.acquire("u1", 60) is None


def test_a_leaked_slot_expires_on_its_own():
    clock = Clock()
    lim = StreamLimiter(1, clock=clock)
    assert lim.acquire("u1", 30) is not None                          # never released (crash)
    assert lim.acquire("u1", 30) is None
    clock.t += 31
    assert lim.acquire("u1", 30) is not None and lim.active("u1") == 1


def test_limit_from_env(monkeypatch):
    monkeypatch.delenv("ASPM_API_SSE_MAX_PER_USER", raising=False)
    assert limit_from_env() == 5
    for raw, want in (("3", 3), ("0", 1), ("9999", 100), ("x", 5)):
        monkeypatch.setenv("ASPM_API_SSE_MAX_PER_USER", raw)
        assert limit_from_env() == want


def test_guarded_stream_releases_however_it_ends():
    released = []

    async def body(n, fail=False):
        for i in range(n):
            yield f"chunk{i}"
        if fail:
            raise RuntimeError("boom")

    async def run():
        out = [c async for c in _guarded(body(3), lambda: released.append("done"))]
        g = _guarded(body(5), lambda: released.append("closed"))
        await g.__anext__()
        await g.aclose()                                              # client disconnected mid-stream
        try:
            async for _ in _guarded(body(1, fail=True), lambda: released.append("failed")):
                pass
        except RuntimeError:
            pass
        return out
    assert asyncio.run(run()) == ["chunk0", "chunk1", "chunk2"]
    assert released == ["done", "closed", "failed"]


# ---------------------------------------------------------------- the cap over HTTP

def test_the_sixth_stream_gets_429_with_retry_after(app, client, conn, limiter):
    use_settings(app)
    full_lifecycle(conn)
    held = [limiter.acquire(USER, 600) for _ in range(5)]            # five streams already open
    r = client.get("/api/v1/jobs/req-1/events")
    assert r.status_code == 429 and r.headers["retry-after"] == "5"
    e = r.json()["error"]
    assert e["code"] == "RATE_LIMITED" and e["details"] == [{"reason": "too_many_streams", "limit": 5}]
    validate(r.json(), "Error")
    held[0]()                                                         # one closes: the next one is allowed
    ok = client.get("/api/v1/jobs/req-1/events")
    assert ok.status_code == 200 and parse(ok.text)[0]
    assert limiter.active(USER) == 4                                  # the finished stream gave its slot back


def test_other_users_are_not_blocked(app, client, conn, limiter):
    use_settings(app)
    full_lifecycle(conn)
    for _ in range(5):
        limiter.acquire(USER, 600)
    app.dependency_overrides[deps.get_current_user] = lambda: {"id": "someone-else"}
    assert TestClient(app).get("/api/v1/jobs/req-1/events").status_code == 200


def test_rejected_requests_never_use_a_slot(app, client, conn, limiter):
    use_settings(app)
    full_lifecycle(conn)
    assert client.get("/api/v1/jobs/req-404/events").status_code == 404
    assert client.get("/api/v1/jobs/req-1/events", headers={"Last-Event-ID": "x"}).status_code == 422
    assert limiter.active(USER) == 0


def test_a_finished_stream_frees_its_slot(app, client, conn, limiter):
    use_settings(app)
    full_lifecycle(conn)
    for _ in range(12):                                               # more than the cap, one after another
        assert client.get("/api/v1/jobs/req-1/events").status_code == 200
    assert limiter.active(USER) == 0


def test_five_real_concurrent_streams_then_a_sixth(app, conn, limiter):
    """Five streams really open at once on a scan that never finishes; the sixth is refused; after they end, allowed."""
    app.dependency_overrides[deps.get_stream_settings] = lambda: StreamSettings(0.05, 0.1, 2.0, 10)
    new_request(conn)                                                 # requested: nothing ends it
    results = []

    def hold():
        c = TestClient(app)
        results.append(c.get("/api/v1/jobs/req-1/events").status_code)
    threads = [threading.Thread(target=hold) for _ in range(5)]
    for t in threads:
        t.start()
    deadline = time.monotonic() + 5
    while limiter.active(USER) < 5 and time.monotonic() < deadline:
        time.sleep(0.02)
    assert limiter.active(USER) == 5
    sixth = TestClient(app).get("/api/v1/jobs/req-1/events")
    assert sixth.status_code == 429 and sixth.headers["retry-after"] == "5"
    for t in threads:
        t.join(10)
    assert results == [200] * 5 and limiter.active(USER) == 0
    app.dependency_overrides[deps.get_stream_settings] = lambda: StreamSettings(0.05, 0.1, 0.4, 10)
    assert TestClient(app).get("/api/v1/jobs/req-1/events").status_code == 200

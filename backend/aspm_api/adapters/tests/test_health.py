"""HealthService (contract 5.7) with the orchestrator's real Settings and fakes for the network."""
from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone

import pytest
from aspm.dtrack import DTrackError
from aspm.models import Settings
from aspm.pull import PullError

from aspm_api.adapters import health as H
from aspm_api.adapters.interfaces import IntegrationHealth, NotFound, UpstreamUnavailable

NOW = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)
SECRET = "SECRET-VALUE"


class Sec:
    def __init__(self, **v):
        self.v = v

    def get(self, name):
        return self.v.get(name)


class Dojo:
    def __init__(self, result=3):
        self.result = result

    def ping(self):
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def settings(tmp_path, **over):
    return Settings(dojo={"url": "https://dojo.internal.example"}, root=tmp_path, **over)


def svc(tmp_path, dojo=None, sec=None, manifests=("wazuh", "gvm"), **kw):
    s = kw.pop("settings", None) or settings(tmp_path)
    h = H.OrchestratorHealthService(s, sec or Sec(), dojo=dojo or Dojo(), clock=lambda: NOW, **kw)
    h._manifest_names = lambda: set(manifests)
    return h


def make_state(tmp_path, feed_hours=None):
    d = tmp_path / "data"
    d.mkdir(exist_ok=True)
    c = sqlite3.connect(d / "state.db")
    c.execute("CREATE TABLE runs (id INTEGER)")
    c.execute("CREATE TABLE feed_state (feed TEXT, fetched_at TEXT, record_count INTEGER)")
    if feed_hours is not None:
        c.execute("INSERT INTO feed_state VALUES ('epss', ?, 1)",
                  ((datetime.now(timezone.utc) - timedelta(hours=feed_hours)).isoformat(),))
    c.commit()
    c.close()


def by_id(items):
    return {i.id: i for i in items}


def test_check_all_returns_the_eight_contract_ids_in_order(tmp_path):
    make_state(tmp_path, 1)
    out = svc(tmp_path).check_all()
    assert [i.id for i in out] == list(H.ORDER) and all(isinstance(i, IntegrationHealth) for i in out)
    assert all(i.checked_at == NOW for i in out)


def test_defectdojo_ok_fail_and_not_configured(tmp_path):
    ok = svc(tmp_path, dojo=Dojo(4)).check("defectdojo")
    assert (ok.status, ok.detail) == ("ok", "reachable, token valid, 4 product(s) visible") and ok.latency_ms is not None
    for reason, text in (("timeout", "timed out"), ("unauthorized", "credentials rejected (401)"),
                         ("forbidden", "permission denied (403)"), ("unreachable", "unreachable")):
        r = svc(tmp_path, dojo=Dojo(UpstreamUnavailable("defectdojo", reason))).check("defectdojo")
        assert (r.status, r.detail) == ("fail", text)
    r = svc(tmp_path, dojo=Dojo(UpstreamUnavailable("defectdojo", "not_configured"))).check("defectdojo")
    assert r.status == "fail" and r.detail == "DOJO_TOKEN is not set"


def test_dependency_track_disabled_unconfigured_ok_and_failures_without_leaks(tmp_path):
    assert svc(tmp_path).check("dependency_track").status == "disabled"
    s = settings(tmp_path, dtrack={"url": "https://dt.internal.example"})
    r = svc(tmp_path, settings=s, sec=Sec()).check("dependency_track")
    assert r.status == "warn" and "DT_TOKEN" in r.detail

    class OK:
        def ping(self):
            return 12

    r = svc(tmp_path, settings=s, sec=Sec(DT_TOKEN=SECRET), dt_client_factory=lambda u, k, v: OK()
            ).check("dependency_track")
    assert (r.status, r.detail) == ("ok", "reachable, key valid, 12 project(s)")

    class Bad:
        def ping(self):
            raise DTrackError("project list -> HTTP 403: " + SECRET + " at dt.internal.example")

    r = svc(tmp_path, settings=s, sec=Sec(DT_TOKEN=SECRET), dt_client_factory=lambda u, k, v: Bad()
            ).check("dependency_track")
    assert (r.status, r.detail) == ("warn", "permission denied (403)")
    assert SECRET not in r.detail and "internal" not in r.detail


def test_wazuh_states(tmp_path):
    assert svc(tmp_path, manifests=()).check("wazuh").status == "disabled"           # nothing enabled, nothing configured
    r = svc(tmp_path).check("wazuh")                                                  # scan tool on, variables missing
    assert r.status == "warn" and "WAZUH_INDEXER_URL" in r.detail and "agent API not configured" in r.detail
    sec = Sec(WAZUH_INDEXER_URL="https://w.internal.example:9200", WAZUH_USER="u", WAZUH_PASS=SECRET)
    ok = svc(tmp_path, sec=sec, wazuh_ping=lambda *a, **k: 4481).check("wazuh")
    assert (ok.status, ok.detail) == ("ok", "indexer reachable, 4481 vulnerability document(s) visible; "
                                            "agent API not configured (agents unavailable)")
    assert svc(tmp_path, sec=sec, wazuh_ping=lambda *a, **k: 0).check("wazuh").status == "warn"
    # configured without the scan tool being enabled: monitoring still works, so it is not "disabled"
    assert svc(tmp_path, sec=sec, manifests=(), wazuh_ping=lambda *a, **k: 3).check("wazuh").status == "ok"

    def boom(*a, **k):
        raise PullError("cannot reach the Wazuh indexer: ConnectionError: host=w.internal.example " + SECRET)
    r = svc(tmp_path, sec=sec, wazuh_ping=boom).check("wazuh")
    assert r.status == "warn" and r.detail.startswith("indexer unreachable") and SECRET not in r.detail
    assert "internal" not in r.detail


def test_wazuh_agent_api_part(tmp_path):
    sec = Sec(WAZUH_INDEXER_URL="https://i", WAZUH_USER="u", WAZUH_PASS=SECRET, WAZUH_API_URL="https://m.internal.example:55000",
              WAZUH_API_USER="api", WAZUH_API_PASS=SECRET)
    good = svc(tmp_path, sec=sec, wazuh_ping=lambda *a, **k: 5, wazuh_api_ping=lambda *a: 7).check("wazuh")
    assert (good.status, good.detail) == ("ok", "indexer reachable, 5 vulnerability document(s) visible; "
                                                "agent API reachable, 7 agent(s)")

    def down(*a):
        raise UpstreamUnavailable("wazuh", "unauthorized")
    bad = svc(tmp_path, sec=sec, wazuh_ping=lambda *a, **k: 5, wazuh_api_ping=down).check("wazuh")
    assert bad.status == "warn" and bad.detail.endswith("agent API credentials rejected (401)")
    only_api = Sec(WAZUH_API_URL="https://m", WAZUH_API_USER="a", WAZUH_API_PASS=SECRET)
    r = svc(tmp_path, sec=only_api, wazuh_api_ping=lambda *a: 2).check("wazuh")
    assert r.status == "warn" and "WAZUH_INDEXER_URL" in r.detail and "agent API reachable, 2 agent(s)" in r.detail


def test_docker_is_always_unknown_and_never_timed(tmp_path):
    r = svc(tmp_path).check("docker")
    assert (r.status, r.latency_ms) == ("unknown", None)


def test_gvm_and_smtp(tmp_path):
    assert svc(tmp_path, manifests=()).check("gvm").status == "disabled"
    assert svc(tmp_path).check("gvm").status == "warn"                         # no gvm block
    s = settings(tmp_path, gvm={"compose_dir": str(tmp_path)})
    r = svc(tmp_path, settings=s).check("gvm")
    assert r.status == "warn" and "GVM_USER/GVM_PASS not set" in r.detail
    assert svc(tmp_path).check("smtp").status == "disabled"
    s = settings(tmp_path, notify={"smtp": {"host": "smtp.corp.test"}, "to": ["sec@corp.test"]})
    assert svc(tmp_path, settings=s).check("smtp").status == "ok"


def test_state_db_and_feeds_are_read_only_and_never_create_files(tmp_path):
    r = svc(tmp_path).check("state_db")
    assert (r.status, r.detail) == ("fail", "state database not found")
    assert not (tmp_path / "data").exists()                                   # nothing was created
    assert svc(tmp_path).check("feeds").status == "warn"
    make_state(tmp_path, None)
    assert svc(tmp_path).check("state_db").status == "ok"
    assert svc(tmp_path).check("feeds").detail == "EPSS/KEV feeds not fetched yet"
    (tmp_path / "data" / "state.db").unlink()
    make_state(tmp_path, 5)
    assert svc(tmp_path).check("feeds").status == "ok"
    (tmp_path / "data" / "state.db").unlink()
    make_state(tmp_path, 100)
    f = svc(tmp_path).check("feeds")
    assert f.status == "warn" and "stale" in f.detail
    ro = sqlite3.connect(f"file:{tmp_path / 'data' / 'state.db'}?mode=ro", uri=True)
    with pytest.raises(sqlite3.OperationalError):
        ro.execute("CREATE TABLE x (a)")


def test_unknown_id_is_not_found_and_a_crashing_check_becomes_fail(tmp_path):
    h = svc(tmp_path)
    for bad in ("redis", "", "_check_docker"):
        with pytest.raises(NotFound):
            h.check(bad)
    h._check_docker = lambda: 1 / 0
    r = h.check("docker")
    assert (r.status, r.detail) == ("fail", "check failed unexpectedly")


@pytest.mark.parametrize("text,reason", [
    ("Dojo rejected the token (401)", "unauthorized"), ("permission denied on /x (403)", "forbidden"),
    ("project list -> HTTP 403: x", "forbidden"), ("cannot reach Dojo at http://h: boom", "unreachable"),
    ("HTTP 500 oops", "error"), ("", "error")])
def test_classify_text(text, reason):
    assert H.classify_text(text) == reason

import json

import pytest
import requests

from aspm.assets import build_assets
from aspm.config import Secrets
from aspm.pipeline import execute_job
from aspm.pull import PullError, fetch_documents, run_pull, to_finding, tls_setting, wazuh_ping
from aspm.scheduler import evaluate
from conftest import PTYPES, product
from fakes import FakeDojo, FakeRunner
from test_pipeline import env, job  # noqa: F401  (shared fixtures/helpers)


def doc(agent="web-01", vid="CVE-2023-4911", pkg="libc6", ver="2.36-9", sev="High", score=7.8, **extra):
    d = {"agent": {"id": "001", "name": agent},
         "package": {"name": pkg, "version": ver, "type": "deb"},
         "host": {"os": {"full": "Debian 12"}},
         "vulnerability": {"id": vid, "severity": sev, "description": "Buffer overflow in ld.so",
                           "reference": "https://nvd.nist.gov/vuln/detail/" + vid,
                           "score": {"base": score, "version": "3.1"}, "detected_at": "2026-10-20T08:11:00.000Z"}}
    d.update(extra)
    return d


# ------------------------------------------------------------------ normalizing
def test_to_finding_maps_the_wazuh_document():
    f = to_finding(doc())
    assert f["title"] == "CVE-2023-4911 in libc6 2.36-9" and f["severity"] == "High"
    assert f["vulnerability_ids"] == ["CVE-2023-4911"] and f["cvssv3_score"] == 7.8
    assert f["component_name"] == "libc6" and f["component_version"] == "2.36-9"
    assert f["date"] == "2026-10-20" and f["active"] is True
    assert f["unique_id_from_tool"] == "001:CVE-2023-4911:libc6:2.36-9"
    assert "Agent: web-01 (id 001)" in f["description"] and "Debian 12" in f["description"]
    assert f["references"].startswith("https://nvd.nist.gov") and f["tags"] == ["wazuh", "agent:web-01"]


def test_unscored_or_unknown_severity_becomes_info_with_a_marker_tag():
    f = to_finding(doc(sev="Untriaged", score=None))
    assert f["severity"] == "Info" and "wazuh-severity:untriaged" in f["tags"] and "cvssv3_score" not in f


def test_cvss2_scores_are_not_reported_as_cvss3():
    d = doc()
    d["vulnerability"]["score"]["version"] = "2.0"
    assert "cvssv3_score" not in to_finding(d)


def test_flat_dotted_keys_and_list_references_are_accepted():
    flat = {"agent.id": "002", "agent.name": "db-01", "package.name": "openssl", "package.version": "3.0",
            "vulnerability.id": "CVE-2024-1", "vulnerability.severity": "Critical",
            "vulnerability.reference": ["https://a", "https://b"]}
    f = to_finding(flat)
    assert f["severity"] == "Critical" and f["references"] == "https://a\nhttps://b"
    assert f["unique_id_from_tool"] == "002:CVE-2024-1:openssl:3.0"


def test_missing_fields_do_not_crash():
    f = to_finding({})
    assert f["title"] == "unknown in unknown-package" and f["severity"] == "Info"


# --------------------------------------------------------------------- fetching
class Resp:
    def __init__(self, status=200, body=None, text=""):
        self.status_code, self._b, self.text = status, body or {}, text

    def json(self):
        return self._b


class ScrollSession:
    """Fake requests.Session for the scroll API."""
    def __init__(self, pages, first_status=200, bad_first_field=False):
        self.pages, self.calls, self.first_status, self.bad_first_field = list(pages), [], first_status, bad_first_field
        self.auth = self.verify = None
        self.deleted = False

    def post(self, url, params=None, json=None, timeout=0):
        self.calls.append((url, params, json))
        if "/_search/scroll" in url:
            return Resp(200, self._page())
        if self.bad_first_field and json["query"]["terms"].get("agent.name") is not None:
            return Resp(400, text="text fields are not optimised")
        if self.first_status != 200:
            return Resp(self.first_status, text="denied")
        return Resp(200, self._page())

    def _page(self):
        hits = self.pages.pop(0) if self.pages else []
        return {"_scroll_id": "S1", "hits": {"hits": [{"_source": h} for h in hits]}}

    def delete(self, url, json=None, timeout=0):
        self.deleted = True
        return Resp(200)


def test_fetch_follows_the_scroll_until_empty_and_cleans_up():
    s = ScrollSession([[doc(), doc(vid="CVE-1")], [doc(vid="CVE-2")], []])
    docs = fetch_documents("https://w:9200/", "u", "p", "wazuh-states-vulnerabilities-*", ["web-01"],
                           verify=False, session=s, page=2)
    assert [d["vulnerability"]["id"] for d in docs] == ["CVE-2023-4911", "CVE-1", "CVE-2"]
    url, params, body = s.calls[0]
    assert url == "https://w:9200/wazuh-states-vulnerabilities-*/_search" and params == {"scroll": "2m"}
    assert body["query"] == {"terms": {"agent.name": ["web-01"]}} and body["size"] == 2
    assert s.auth == ("u", "p") and s.verify is False and s.deleted


def test_fetch_falls_back_to_keyword_field_when_agent_name_is_text():
    s = ScrollSession([[doc()], []], bad_first_field=True)
    assert len(fetch_documents("https://w", "u", "p", "idx", ["web-01"], session=s)) == 1
    assert s.calls[1][2]["query"]["terms"] == {"agent.name.keyword": ["web-01"]}


@pytest.mark.parametrize("status,needle", [(401, "rejected the credentials"), (403, "read access on idx"), (500, "HTTP 500")])
def test_fetch_errors_are_explained(status, needle):
    with pytest.raises(PullError, match=needle):
        fetch_documents("https://w", "u", "p", "idx", ["a"], session=ScrollSession([], first_status=status))


def test_fetch_connection_error_is_a_pull_error():
    class Down:
        auth = verify = None
        def post(self, *a, **k):
            raise requests.ConnectionError("no route")
    with pytest.raises(PullError, match="cannot reach the Wazuh indexer"):
        fetch_documents("https://w", "u", "p", "idx", ["a"], session=Down())


def test_fetch_refuses_absurdly_large_results():
    s = ScrollSession([[doc()] * 3, [doc()] * 3, []])
    with pytest.raises(PullError, match="more than 4 documents"):
        fetch_documents("https://w", "u", "p", "idx", ["a"], session=s, page=3, max_docs=4)


def test_ping_counts_documents_without_calling_the_cluster_root():
    class S:
        auth = verify = None
        calls = []
        def post(self, url, json=None, timeout=0):
            self.calls.append(url)
            return Resp(200, {"hits": {"total": {"value": 1932}, "hits": []}})
    s = S()
    assert wazuh_ping("https://w:9200", "u", "p", session=s) == 1932
    assert s.calls == ["https://w:9200/wazuh-states-vulnerabilities-*/_search"]


def test_tls_setting(settings):
    assert tls_setting(settings.model_copy(update={"wazuh": None})) is True
    assert tls_setting(settings.model_copy(update={"wazuh": {"verify_tls": False}})) is False
    assert tls_setting(settings.model_copy(update={"wazuh": {"ca_cert": "/x/root-ca.pem", "verify_tls": False}})) == "/x/root-ca.pem"


# ----------------------------------------------------------------------- runner
def server_asset(manifests, settings, agent="web-01"):
    return build_assets([product(1, "web-server", ["kind:server"],
        f"---aspm---\nhosts: [203.0.113.10]\nwazuh_agent: {agent}\n---end---", ptype=8)],
        PTYPES, manifests, settings)[0]


@pytest.fixture
def wazuh_env(monkeypatch):
    monkeypatch.setenv("WAZUH_INDEXER_URL", "https://w:9200")
    monkeypatch.setenv("WAZUH_USER", "vuln_reader")
    monkeypatch.setenv("WAZUH_PASS", "pw")


class Log:
    def __init__(self):
        self.buf = b""

    def write(self, b):
        self.buf += b


def test_run_pull_writes_generic_findings_and_a_debug_sample(manifests, settings, tmp_path, wazuh_env, monkeypatch):
    monkeypatch.setattr("aspm.pull.fetch_documents", lambda *a, **k: [doc(), doc(vid="CVE-2")])
    a = server_asset(manifests, settings)
    notes = run_pull(manifests["wazuh"], a, Secrets(None), settings, tmp_path, Log())
    data = json.loads((tmp_path / "wazuh.json").read_text())
    assert [f["vulnerability_ids"] for f in data["findings"]] == [["CVE-2023-4911"], ["CVE-2"]]
    assert len(json.loads((tmp_path / "wazuh-sample.json").read_text())) == 2
    assert notes == ["pulled 2 vulnerability document(s): web-01=2"]


def test_zero_documents_fail_instead_of_closing_every_finding(manifests, settings, tmp_path, wazuh_env, monkeypatch):
    monkeypatch.setattr("aspm.pull.fetch_documents", lambda *a, **k: [])
    with pytest.raises(PullError, match="NOT closed by mistake"):
        run_pull(manifests["wazuh"], server_asset(manifests, settings), Secrets(None), settings, tmp_path, Log())
    assert not (tmp_path / "wazuh.json").exists()


def test_one_silent_agent_is_reported_but_does_not_fail(manifests, settings, tmp_path, wazuh_env, monkeypatch):
    monkeypatch.setattr("aspm.pull.fetch_documents", lambda *a, **k: [doc(agent="web-01")])
    a = server_asset(manifests, settings, agent="[web-01, web-02]")
    notes = run_pull(manifests["wazuh"], a, Secrets(None), settings, tmp_path, Log())
    assert any("no documents for agent(s) ['web-02']" in n for n in notes)


def test_missing_credentials_are_named(manifests, settings, tmp_path, monkeypatch):
    for n in ("WAZUH_INDEXER_URL", "WAZUH_USER", "WAZUH_PASS"):
        monkeypatch.delenv(n, raising=False)
    with pytest.raises(PullError, match="WAZUH_INDEXER_URL, WAZUH_USER, WAZUH_PASS not set"):
        run_pull(manifests["wazuh"], server_asset(manifests, settings), Secrets(None), settings, tmp_path, Log())


def test_asset_without_agent_is_refused(manifests, settings, tmp_path, wazuh_env):
    a = build_assets([product(1, "x", ["kind:server"], "---aspm---\nhosts: [203.0.113.10]\n---end---", ptype=8)],
                     PTYPES, manifests, settings)[0]
    with pytest.raises(PullError, match="no wazuh_agent"):
        run_pull(manifests["wazuh"], a, Secrets(None), settings, tmp_path, Log())


# --------------------------------------------------------------------- pipeline
def wazuh_job(env, manifests, dojo, **kw):
    env["asset"] = server_asset(manifests, env["settings"])
    return execute_job(**job(env, manifests, "wazuh", "pull", "web-01", runner=FakeRunner(), dojo=dojo, **kw))


def test_pipeline_pulls_imports_and_enriches(env, manifests, wazuh_env, monkeypatch):
    monkeypatch.setattr("aspm.pull.fetch_documents", lambda *a, **k: [doc(), doc(vid="CVE-2")])

    class Enr:
        def run_for_test(self, test_id, weight):
            from aspm.enrich import EnrichStats
            self.called = (test_id, weight)
            return EnrichStats(examined=2, changed=2)
    enr, dojo = Enr(), FakeDojo()
    res = wazuh_job(env, manifests, dojo, enricher=enr)
    assert res.status == "success", res.error
    path, data, text = dojo.posts[0]
    assert path == "/api/v2/reimport-scan/" and data["scan_type"] == "Generic Findings Import"
    assert data["engagement_name"] == "wazuh-prod" and data["test_title"] == "web-server"
    assert len(json.loads(text)["findings"]) == 2 and enr.called == (42, 4)    # the asset's criticality (high = 4) is passed on
    assert any("pulled 2 vulnerability document(s)" in n for n in res.notes)


def test_pipeline_zero_documents_fails_and_imports_nothing(env, manifests, wazuh_env, monkeypatch):
    monkeypatch.setattr("aspm.pull.fetch_documents", lambda *a, **k: [])
    dojo = FakeDojo()
    res = wazuh_job(env, manifests, dojo)
    assert res.status == "failed" and "NOT closed by mistake" in res.error and not dojo.posts


def test_pipeline_indexer_down_fails_cleanly(env, manifests, wazuh_env, monkeypatch):
    def boom(*a, **k):
        raise PullError("cannot reach the Wazuh indexer")
    monkeypatch.setattr("aspm.pull.fetch_documents", boom)
    res = wazuh_job(env, manifests, FakeDojo())
    assert res.status == "failed" and "cannot reach" in res.error


# -------------------------------------------------------------------- scheduler
def test_scheduler_runs_http_pull_jobs_and_gmp_jobs_follow_their_window(manifests, settings):
    from aspm.scheduler import expand_jobs
    from datetime import datetime, timezone
    srv = build_assets([product(1, "web-server", ["kind:server", "scan:gvm"],
        "---aspm---\nhosts: [203.0.113.10]\nwazuh_agent: web-01\n---end---", ptype=8)], PTYPES, manifests, settings)
    jobs, _ = expand_jobs(srv, manifests)
    h = {"running": False, "last_success": None, "last_finish": None, "consecutive_failures": 0}
    now = datetime(2026, 10, 28, 12, tzinfo=timezone.utc)
    by_tool = {j.tool: evaluate(j, h, now, settings) for j in jobs}
    assert by_tool["wazuh"].action == "run" and by_tool["wazuh"].job.every == "1d"
    assert by_tool["gvm"].action == "wait" and by_tool["gvm"].reason.startswith("outside start window")   # 12:00 UTC

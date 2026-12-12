"""Step C: Wazuh read adapter (indexer for vulnerabilities, manager API for agents) on the owner's real documents."""
from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest
import requests
from fakes import FakeIndexer, FakeManager, wazuh_docs

from aspm_api.adapters import wazuh_monitoring as W
from aspm_api.adapters.interfaces import UpstreamUnavailable, ValidationFailed
from aspm_api.adapters.wazuh_client import MissingWazuhClient, ReadWazuhIndexer, ReadWazuhManagerAPI

NOW = datetime(2026, 12, 7, 12, 0, 0, tzinfo=timezone.utc)
IDX = "wazuh-states-vulnerabilities-*"


def make(indexer=None, manager=None, ttl=30.0, clock=None):
    ix = indexer or FakeIndexer()
    mg = manager if manager is not None else FakeManager()
    t = clock or (lambda: 0.0)
    return W.WazuhMonitoringService(ix, mg, index=IDX, clock=lambda: NOW, summary_ttl=ttl, mono=t), ix, mg


def ids(page):
    return [f"{v.agent_id}:{v.cve}" for v in page.items]


# ------------------------------------------------------------------ mapping on real documents
def test_real_document_maps_per_the_rules():
    v = W.map_vulnerability(wazuh_docs()[0])
    assert (v.agent_id, v.agent_name, v.cve, v.severity, v.category) == ("002", "PEAK", "CVE-2026-62697", "high",
                                                                          "vulnerability")
    assert v.package == "Microsoft Windows 10 Pro 10.0.19045.6466 10.0.19045.6466"
    assert v.detected_at == datetime(2026, 11, 27, 3, 13, 27, 187000, tzinfo=timezone.utc)
    assert W.map_vulnerability(wazuh_docs()[1]).severity == "medium"


@pytest.mark.parametrize("raw,expected", [("Critical", "critical"), ("CRITICAL", "critical"), ("high", "high"),
                                          ("Untriaged", "info"), (None, "info"), ("", "info"), ("weird", "info")])
def test_severity_mapping(raw, expected):
    assert W.severity_of(raw) == expected


def test_package_and_missing_fields():
    docs = wazuh_docs()
    assert W.map_vulnerability(docs[-1]).package == "curl"                    # empty version: just the name
    v = W.map_vulnerability({})
    assert (v.agent_id, v.cve, v.severity, v.package, v.detected_at) == ("unknown", "unknown", "info", None, None)
    assert W.map_vulnerability({"vulnerability": {"detected_at": "garbage"}}).detected_at is None


def test_models_conform_to_the_contract():
    jsonschema = pytest.importorskip("jsonschema")
    import yaml
    from test_interfaces import _contract_path, _jsonschema, _keys_equal
    S = yaml.safe_load(_contract_path().read_text())["components"]["schemas"]
    svc, *_ = make()
    for model, name in ((svc.vulnerabilities().items[0], "MonitoringVulnerability"), (svc.agents().items[0], "MonitoringAgent"),
                        (svc.summary(), "MonitoringSummary")):
        d = model.model_dump(mode="json")
        _keys_equal(d, S[name])
        jsonschema.validate(d, _jsonschema(S[name]))


# ------------------------------------------------------------------ vulnerabilities
def test_list_sends_a_stable_sorted_paged_search_and_reads_the_total():
    svc, ix, _ = make()
    page = svc.vulnerabilities(page=1, page_size=3)
    body = ix.calls[0][1]
    assert ix.calls[0][0] == IDX and body["from"] == 0 and body["size"] == 3 and body["track_total_hits"] is True
    assert body["query"] == {"match_all": {}} and [list(s)[0] for s in body["sort"]] == [
        "vulnerability.detected_at", "agent.id", "vulnerability.id"]
    assert page.total == 8 and len(page.items) == 3
    # newest detection first; the two real documents share a detection time, so agent id then CVE id decide
    assert ids(page) == ["001:CVE-2026-0001", "002:CVE-2026-103567", "002:CVE-2026-62697"]
    walked = [i for n in range(1, 5) for i in ids(svc.vulnerabilities(page=n, page_size=3))]
    assert len(walked) == 8 and len(set(walked)) == 8


def test_severity_filters_including_info_as_everything_else():
    svc, ix, _ = make()
    L = lambda s: sorted(v.cve for v in svc.vulnerabilities(severity=s, page_size=50).items)
    assert L("critical") == ["CVE-2026-0001", "CVE-2026-0003"]                       # Critical and CRITICAL
    assert L("high") == ["CVE-2026-62697"] and L("medium") == ["CVE-2026-103567"]
    assert L("low") == ["CVE-2026-0002", "CVE-2026-0006"]
    assert L("info") == ["CVE-2026-0004", "CVE-2026-0005"]                            # Untriaged and no severity
    assert "must_not" in ix.calls[-1][1]["query"]["bool"] and "filter" not in ix.calls[-1][1]["query"]["bool"]
    total = sum(len(L(s)) for s in ("critical", "high", "medium", "low", "info"))
    assert total == svc.vulnerabilities().total


def test_agent_filter_matches_id_or_name_and_combines_with_severity():
    svc, ix, _ = make()
    assert {v.cve for v in svc.vulnerabilities(agent="PEAK", page_size=50).items} == {
        "CVE-2026-62697", "CVE-2026-103567", "CVE-2026-0006"}
    assert svc.vulnerabilities(agent="003").total == 2
    assert [v.cve for v in svc.vulnerabilities(agent="PEAK", severity="low").items] == ["CVE-2026-0006"]
    assert svc.vulnerabilities(agent="nobody").total == 0
    should = ix.calls[0][1]["query"]["bool"]["filter"][0]["bool"]
    assert {"term": {"agent.id": "PEAK"}} in should["should"] and {"term": {"agent.name": "PEAK"}} in should["should"]


def test_filters_ignored_by_the_server_are_detected():
    svc, *_ = make(FakeIndexer(ignore_query=True))
    for kw in ({"severity": "critical"}, {"agent": "003"}):
        with pytest.raises(UpstreamUnavailable) as e:
            svc.vulnerabilities(**kw)
        assert e.value.reason == "malformed"


def test_paging_limits_and_bad_values():
    svc, ix, _ = make()
    for kw in ({"page": 0}, {"page_size": 0}, {"page_size": 201}, {"severity": "urgent"}, {"page": 51, "page_size": 200},
               {"page": 10_000, "page_size": 10}):
        with pytest.raises(ValidationFailed):
            svc.vulnerabilities(**kw)
    assert ix.calls == []                                                           # rejected before any request
    svc.vulnerabilities(page=50, page_size=200)                                     # exactly the 10,000 window: allowed


def test_malformed_indexer_answers_are_typed():
    class Odd:
        def __init__(self, data):
            self.data = data

        def search(self, i, b):
            return self.data
    for data in ({}, {"hits": {"total": {}, "hits": []}}, {"hits": {"total": {"value": 1}, "hits": "x"}}):
        with pytest.raises(UpstreamUnavailable) as e:
            W.WazuhMonitoringService(Odd(data), MissingWazuhClient(), clock=lambda: NOW).vulnerabilities()
        assert e.value.reason == "malformed"


def test_output_contains_nothing_but_contract_fields():
    svc, *_ = make()
    text = json.dumps([v.model_dump(mode="json") for v in svc.vulnerabilities(page_size=50).items])
    for forbidden in ("reference", "description", "scanner", "cti.wazuh", "msrc.microsoft", "Use after free", "kernel", "platform"):
        assert forbidden not in text


# ------------------------------------------------------------------ agents
def test_agents_come_from_the_manager_api_without_the_manager_itself():
    svc, _, mg = make()
    page = svc.agents(page=1, page_size=2)
    q = mg.calls[0][1]
    assert mg.calls[0][0] == "/agents" and q["limit"] == 2 and q["offset"] == 0 and q["sort"] == "+name"
    assert q["q"] == "id!=000" and "lastKeepAlive" in q["select"]
    assert page.total == 4 and [a.name for a in page.items] == ["new-host", "old-host"]   # sorted by name, case-insensitive
    assert [a.name for a in svc.agents(page=2, page_size=2).items] == ["PEAK", "srv-a"]
    a = {x.id: x for x in svc.agents(page_size=50).items}
    assert (a["001"].status, a["001"].ip, a["001"].os, a["001"].category) == ("active", "10.0.0.5", "Ubuntu 24.04.1 LTS", "agent")
    assert a["002"].os == "Microsoft Windows 10 Pro 10.0.19045.6466"
    assert a["001"].last_keepalive == datetime(2026, 12, 7, 9, 59, 50, tzinfo=timezone.utc)
    assert a["003"].os is None and a["004"].ip is None and a["004"].last_keepalive is None      # 9999 placeholder
    assert a["004"].status == "never_connected" and "000" not in a


def test_manager_listed_by_a_server_that_ignored_q_is_still_not_returned():
    svc, *_ = make(manager=FakeManager(include_manager=True))
    assert "000" not in [a.id for a in svc.agents(page_size=50).items]


def test_agents_without_the_manager_api_answer_not_configured():
    svc, *_ = make(manager=MissingWazuhClient())
    with pytest.raises(UpstreamUnavailable) as e:
        svc.agents()
    assert (e.value.source, e.value.reason) == ("wazuh", "not_configured")


def test_agent_errors_and_bad_payloads_are_typed():
    svc, *_ = make(manager=FakeManager(fail=UpstreamUnavailable("wazuh", "unauthorized")))
    with pytest.raises(UpstreamUnavailable) as e:
        svc.agents()
    assert e.value.reason == "unauthorized"

    class Odd:
        def get(self, path, **p):
            return {"affected_items": [{"name": "no id"}], "total_affected_items": 1}
    with pytest.raises(UpstreamUnavailable) as e:
        W.WazuhMonitoringService(FakeIndexer(), Odd(), clock=lambda: NOW).agents()
    assert e.value.reason == "malformed"

    class Odd2:
        def get(self, path, **p):
            return {"affected_items": "x"}
    with pytest.raises(UpstreamUnavailable):
        W.WazuhMonitoringService(FakeIndexer(), Odd2(), clock=lambda: NOW).agents()


# ------------------------------------------------------------------ summary
def test_summary_counts_vulnerabilities_by_four_severities_and_agents_by_status():
    svc, ix, mg = make()
    s = svc.summary()
    assert s.vulnerabilities.model_dump() == {"critical": 2, "high": 1, "medium": 1, "low": 2}     # info is not in the contract
    assert s.agents.model_dump() == {"total": 4, "active": 2, "disconnected": 1}                     # never_connected: in total only
    assert ix.calls[0][1]["size"] == 0 and len(mg.calls) == 3


def test_summary_sections_are_independent_and_never_zeros():
    s = make(manager=MissingWazuhClient())[0].summary()
    assert s.agents is None and s.vulnerabilities is not None                       # no manager API: agents null
    down = FakeIndexer()
    down.search = lambda i, b: (_ for _ in ()).throw(UpstreamUnavailable("wazuh", "timeout"))
    s = make(indexer=down)[0].summary()
    assert s.vulnerabilities is None and s.agents.total == 4                         # indexer down: only that section is null


def test_summary_raises_when_every_source_that_was_tried_failed():
    down = FakeIndexer()
    down.search = lambda i, b: (_ for _ in ()).throw(UpstreamUnavailable("wazuh", "timeout"))
    with pytest.raises(UpstreamUnavailable) as e:
        make(indexer=down, manager=FakeManager(fail=UpstreamUnavailable("wazuh", "unreachable")))[0].summary()
    assert e.value.reason == "timeout"
    with pytest.raises(UpstreamUnavailable) as e:                                      # nothing configured at all
        W.WazuhMonitoringService(MissingWazuhClient(), MissingWazuhClient(), clock=lambda: NOW).summary()
    assert e.value.reason == "not_configured"


def test_summary_is_cached_briefly():
    now = [0.0]
    svc, ix, mg = make(clock=lambda: now[0])
    svc.summary()
    n = len(ix.calls) + len(mg.calls)
    svc.summary()
    assert len(ix.calls) + len(mg.calls) == n
    now[0] = 31.0
    svc.summary()
    assert len(ix.calls) + len(mg.calls) == 2 * n


# ------------------------------------------------------------------ the clients
SECRET, HOST = "WZ-SECRET-777", "wazuh.internal.example"


class Resp:
    def __init__(self, code=200, body=None, text="", bad_json=False):
        self.status_code, self._b, self.text, self._bad = code, body, text or f"<html>{SECRET} {HOST}</html>", bad_json

    def json(self):
        if self._bad:
            raise ValueError(SECRET)
        return self._b


class Sess:
    def __init__(self, *outcomes):
        self.outcomes, self.calls, self.auth, self.verify, self.headers = list(outcomes), [], None, True, {}

    def _next(self):
        o = self.outcomes.pop(0) if len(self.outcomes) > 1 else self.outcomes[0]
        if isinstance(o, Exception):
            raise o
        return o

    def post(self, url, **kw):
        self.calls.append(("POST", url, kw))
        return self._next()

    def get(self, url, **kw):
        self.calls.append(("GET", url, kw))
        return self._next()


def test_indexer_client_only_searches_and_classifies_errors():
    s = Sess(Resp(200, {"hits": {"total": {"value": 5}}}))
    c = ReadWazuhIndexer(f"https://{HOST}:9200/", "u", SECRET, True, 7, session=s)
    assert c.ping(IDX) == 5
    assert s.calls[0][:2] == ("POST", f"https://{HOST}:9200/{IDX}/_search") and s.calls[0][2]["timeout"] == 7
    assert s.auth == ("u", SECRET)
    for bad in ("../_cluster/settings", "a b", "", "x/_delete_by_query", "idx?pretty"):
        with pytest.raises(ValueError):
            c.search(bad, {})
    assert len(s.calls) == 1                                                        # nothing else was sent
    for outcome, reason in ((requests.ConnectTimeout(HOST), "timeout"), (requests.ConnectionError(HOST), "unreachable"),
                            (Resp(401), "unauthorized"), (Resp(403), "forbidden"), (Resp(404), "error"),
                            (Resp(500), "error"), (Resp(200, bad_json=True), "malformed"), (Resp(200, [1]), "malformed")):
        c = ReadWazuhIndexer(f"https://{HOST}", "u", SECRET, session=Sess(outcome))
        with pytest.raises(UpstreamUnavailable) as e:
            c.search(IDX, {})
        assert (e.value.source, e.value.reason) == ("wazuh", reason)
        assert SECRET not in str(e.value) + repr(e.value) and HOST not in str(e.value) and e.value.__cause__ is None


def test_manager_client_logs_in_once_sends_a_bearer_and_unwraps_data():
    s = Sess(Resp(200, text="eyJ.token.value"), Resp(200, {"data": {"affected_items": [], "total_affected_items": 0}, "error": 0}))
    c = ReadWazuhManagerAPI(f"https://{HOST}:55000/", "api", SECRET, False, 5, session=s)
    assert c.get("/agents", limit=1) == {"affected_items": [], "total_affected_items": 0}
    c.get("/agents", limit=1)
    methods = [(m, u.split(":55000")[1]) for m, u, _ in s.calls]
    assert methods == [("POST", "/security/user/authenticate"), ("GET", "/agents"), ("GET", "/agents")]    # one login
    assert s.calls[0][2]["params"] == {"raw": "true"} and s.calls[0][2]["auth"] == ("api", SECRET)
    assert s.calls[1][2]["headers"] == {"Authorization": "Bearer eyJ.token.value"} and s.verify is False


def test_manager_client_logs_in_again_after_expiry_and_after_one_401():
    now = [0.0]
    s = Sess(Resp(200, text="tok1"), Resp(401), Resp(200, text="tok2"), Resp(200, {"data": {"a": 1}}))
    c = ReadWazuhManagerAPI(f"https://{HOST}", "u", SECRET, session=s, mono=lambda: now[0])
    assert c.get("/agents") == {"a": 1}                                               # 401 -> new token -> retry
    assert [m for m, _, _ in s.calls] == ["POST", "GET", "POST", "GET"]
    assert s.calls[3][2]["headers"]["Authorization"] == "Bearer tok2"
    now[0] = 601.0
    s2 = Sess(Resp(200, text="tok3"), Resp(200, {"data": {}}))
    c._token_at = 0.0
    c.s = s2
    c.get("/agents")
    assert [m for m, _, _ in s2.calls][0] == "POST"                                    # expired token: login first


def test_manager_client_errors_never_leak():
    for first, reason in ((Resp(401), "unauthorized"), (Resp(403), "forbidden"), (Resp(500), "error"),
                          (requests.ConnectTimeout(HOST), "timeout"), (requests.ConnectionError(HOST), "unreachable"),
                          (Resp(200, text=""), "malformed"), (Resp(200, text="two words"), "malformed")):
        c = ReadWazuhManagerAPI(f"https://{HOST}", "u", SECRET, session=Sess(first))
        with pytest.raises(UpstreamUnavailable) as e:
            c.get("/agents")
        assert e.value.reason == reason and SECRET not in str(e.value) and HOST not in str(e.value)
    for second, reason in ((Resp(500), "error"), (Resp(200, bad_json=True), "malformed"), (Resp(200, {"nodata": 1}), "malformed"),
                           (requests.ReadTimeout(), "timeout")):
        c = ReadWazuhManagerAPI(f"https://{HOST}", "u", SECRET, session=Sess(Resp(200, text="t"), second))
        with pytest.raises(UpstreamUnavailable) as e:
            c.get("/agents")
        assert e.value.reason == reason
    from aspm_api.adapters.interfaces import NotFound
    with pytest.raises(NotFound):
        ReadWazuhManagerAPI(f"https://{HOST}", "u", SECRET, session=Sess(Resp(200, text="t"), Resp(404))).get("/x")


def test_manager_json_token_fallback_and_missing_client():
    s = Sess(Resp(200, {"data": {"token": "jwt.abc"}}, text='{"data": {"token": "jwt.abc"}}'), Resp(200, {"data": {}}))
    ReadWazuhManagerAPI(f"https://{HOST}", "u", SECRET, session=s).get("/agents")
    assert s.calls[1][2]["headers"]["Authorization"] == "Bearer jwt.abc"
    m = MissingWazuhClient()
    for call in (lambda: m.search(IDX, {}), lambda: m.ping(IDX), lambda: m.get("/agents")):
        with pytest.raises(UpstreamUnavailable) as e:
            call()
        assert e.value.reason == "not_configured"

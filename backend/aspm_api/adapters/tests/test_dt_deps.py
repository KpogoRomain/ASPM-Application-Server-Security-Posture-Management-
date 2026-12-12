"""Step B: Dependency-Track read adapter, on the owner's real project and vulnerability samples (components are synthetic)."""
from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest
import requests
from fakes import BILLING, INACTIVE, JUICE, KNOWN_ASSETS, OTHER, FakeDT, dt_vuln_objects, load

from aspm_api.adapters import dt_deps as D
from aspm_api.adapters.cvss import cvss3_base_score
from aspm_api.adapters.dt_client import MissingDTClient, ReadDTrackClient
from aspm_api.adapters.interfaces import NotFound, UpstreamUnavailable, ValidationFailed

NOW = datetime(2026, 12, 7, 12, 0, 0, tzinfo=timezone.utc)


def make(fake=None, public_url=None, ttl=60.0, clock=None, known=None):
    fake = fake or FakeDT()
    t = clock or (lambda: 0.0)
    return D.DTrackDependencyService(fake, lambda: set(KNOWN_ASSETS if known is None else known), public_url=public_url,
                                     clock=lambda: NOW, ttl=ttl, mono=t), fake


def n_calls(fake, prefix):
    return len([c for c in fake.calls if c[0].startswith(prefix)])


# ------------------------------------------------------------------ cvss
@pytest.mark.parametrize("vector,score", [
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H", 9.0),         # the real crypto-js advisory (CRITICAL)
    ("CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:H/A:L", 6.4),         # the real jsonwebtoken advisory (MEDIUM)
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N", 5.4),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.8),
])
def test_cvss3_base_score_matches_the_specification(vector, score):
    assert cvss3_base_score(vector) == score


@pytest.mark.parametrize("bad", [None, "", "junk", "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P", "CVSS:3.1/AV:N",
                                 "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:Q/C:H/I:H/A:H"])
def test_cvss3_rejects_anything_that_is_not_a_v3_vector(bad):
    assert cvss3_base_score(bad) is None


def test_cvss_choice_v3_score_then_v2_score_then_vector_then_null():
    assert D.cvss_of({"cvssV3BaseScore": 7.5, "cvssV2BaseScore": 5.0, "cvssV3Vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H"}) == 7.5
    assert D.cvss_of({"cvssV2BaseScore": 5.0}) == 5.0
    assert D.cvss_of({"cvssV3Vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H"}) == 9.0
    assert D.cvss_of({}) is None and D.cvss_of({"cvssV3BaseScore": "x"}) is None


# ------------------------------------------------------------------ small mapping rules
def test_asset_prefix_rules():
    assert D.asset_id_for("demo-webapp/bkimminich/juice-shop", {"demo-webapp"}) == "demo-webapp"
    assert D.asset_id_for("demo-webapp/bkimminich/juice-shop", set()) is None
    assert D.asset_id_for("demo-webapp", {"demo-webapp"}) is None          # no slash: not an asset/xxx project
    assert D.asset_id_for("", {""}) is None


@pytest.mark.parametrize("raw,expected", [("CRITICAL", "critical"), ("High", "high"), ("INFO", "info"),
                                          ("UNASSIGNED", "unassigned"), (None, "unassigned"), ("weird", "unassigned")])
def test_severity_mapping(raw, expected):
    assert D.severity_of(raw) == expected


def test_epoch_milliseconds():
    assert D._ms(1795549674580) == datetime.fromtimestamp(1795549674.58, tz=timezone.utc)
    assert D._ms(None) is None and D._ms("1795549674580") is None and D._ms(True) is None and D._ms(10**30) is None


# ------------------------------------------------------------------ project mapping on the real sample
def test_real_project_maps_and_drops_directDependencies():
    raw = load("dt_project_trimmed.json")[0]
    p = D.map_project(raw, known_assets={"demo-webapp"}, public_url="https://dt.example.org", now=NOW)
    assert (p.uuid, p.name, p.version, p.asset_id) == (JUICE, "demo-webapp/bkimminich/juice-shop", "latest", "demo-webapp")
    assert p.last_bom_import == datetime.fromtimestamp(1795549674.58, tz=timezone.utc)
    assert p.metrics.model_dump() == {"critical": 7, "high": 18, "medium": 23, "low": 2, "unassigned": 3, "components": 552}
    assert p.source_url == f"https://dt.example.org/projects/{JUICE}"
    text = json.dumps(p.model_dump(mode="json"))
    assert "directDependencies" not in text and "helper-validator" not in text and "pkg:oci" not in text
    assert D.map_project(raw, known_assets=set(), public_url=None, now=NOW).asset_id is None
    assert D.map_project(raw, known_assets=set(), public_url=None, now=NOW).source_url is None


def test_project_without_metrics_or_bom_import_gives_zeros_and_null():
    p = D.map_project({"uuid": "u", "name": "a/b"}, known_assets={"a"}, public_url=None, now=NOW)
    assert p.metrics.model_dump() == {"critical": 0, "high": 0, "medium": 0, "low": 0, "unassigned": 0, "components": 0}
    assert p.last_bom_import is None and p.version is None


def test_malformed_project_is_a_typed_error():
    with pytest.raises(UpstreamUnavailable) as e:
        D.map_project({"name": "no uuid"}, known_assets=set(), public_url=None, now=NOW)
    assert e.value.reason == "malformed"


# ------------------------------------------------------------------ contract conformance
def test_models_conform_to_the_contract():
    jsonschema = pytest.importorskip("jsonschema")
    import yaml
    from test_interfaces import _contract_path, _jsonschema, _keys_equal
    S = yaml.safe_load(_contract_path().read_text())["components"]["schemas"]
    svc, _ = make(public_url="https://dt.example.org")
    pairs = svc.vulnerabilities(JUICE, page_size=50).items
    for model, name in ((svc.projects(page_size=50).items[0], "DependencyProject"),
                        (svc.components(JUICE).items[0], "DependencyComponent"), (pairs[0], "DependencyVulnerability"),
                        (next(p for p in pairs if p.vulnerability.severity == "unassigned"), "DependencyVulnerability")):
        d = model.model_dump(mode="json")
        _keys_equal(d, S[name])
        jsonschema.validate(d, _jsonschema(S[name]))
    assert "unassigned" in S["DependencyVulnerability"]["properties"]["vulnerability"]["properties"]["severity"]["enum"]


# ------------------------------------------------------------------ projects
def test_projects_send_both_paging_parameters_and_read_the_total_header():
    svc, fake = make()
    page = svc.projects(page=1, page_size=2)
    assert [p.name for p in page.items] == ["billing-portal/repo", "demo-webapp/bkimminich/juice-shop"]   # by name
    assert page.total == 3                                                    # the inactive project is excluded
    q = fake.calls[0][1]
    assert q["pageSize"] == 2 and q["pageNumber"] == 1 and q["excludeInactive"] == "true"
    assert [p.name for p in svc.projects(page=2, page_size=2).items] == ["other-thing/x"]
    assert INACTIVE not in [p.uuid for p in svc.projects(page_size=50).items]


def test_project_search_and_asset_mapping():
    svc, fake = make()
    p = svc.projects(q="JUICE", page_size=50)
    assert [x.uuid for x in p.items] == [JUICE] and fake.calls[0][1]["searchText"] == "JUICE"
    assert svc.projects(page_size=50).items[0].asset_id == "billing-portal"
    assert [x.asset_id for x in svc.projects(page_size=50).items] == ["billing-portal", "demo-webapp", None]


def test_project_search_ignored_by_the_server_is_detected():
    svc, _ = make(FakeDT(ignore_search=True))
    with pytest.raises(UpstreamUnavailable) as e:
        svc.projects(q="juice")
    assert e.value.reason == "malformed"


def test_projects_of_an_asset_are_filtered_exactly_and_paged_locally():
    svc, fake = make()
    page = svc.projects(asset="billing-portal", page_size=1)
    assert [p.name for p in page.items] == ["billing-portal/repo"] and page.total == 1       # billing-portal/old inactive
    assert fake.calls[0][1]["searchText"] == "billing-portal/"
    n = len(fake.calls)
    svc.projects(asset="billing-portal", page_size=1)
    assert len(fake.calls) == n                                                              # cached
    empty = svc.projects(asset="not-an-asset")
    assert empty.items == [] and empty.total == 0 and len(fake.calls) == n                  # no request at all


def test_bad_paging_is_a_validation_error():
    svc, _ = make()
    for kw in ({"page": 0}, {"page_size": 0}, {"page_size": 201}):
        with pytest.raises(ValidationFailed):
            svc.projects(**kw)
        with pytest.raises(ValidationFailed):
            svc.components(JUICE, **kw)
        with pytest.raises(ValidationFailed):
            svc.vulnerabilities(JUICE, **kw)


def test_project_detail_and_unknown_uuids_are_not_found():
    svc, fake = make()
    assert svc.project(JUICE).asset_id == "demo-webapp"
    n = len(fake.calls)
    for bad in ("nope", "", "../../etc", JUICE + "/x", "g" * 36):
        with pytest.raises(NotFound):
            svc.project(bad)
        with pytest.raises(NotFound):
            svc.components(bad)
        with pytest.raises(NotFound):
            svc.vulnerabilities(bad)
    assert len(fake.calls) == n                                                              # never reached the server
    with pytest.raises(NotFound):
        svc.project("99999999-9999-4999-8999-999999999999")
    with pytest.raises(NotFound):
        svc.components("99999999-9999-4999-8999-999999999999")
    with pytest.raises(NotFound):
        svc.vulnerabilities("99999999-9999-4999-8999-999999999999")


# ------------------------------------------------------------------ components
def test_components_use_metrics_for_the_vulnerability_count_and_drop_the_nested_project():
    svc, fake = make()
    page = svc.components(JUICE, page_size=2)
    assert page.total == 3 and [c.name for c in page.items] == ["base64url", "types-node"]
    assert [c.vulnerability_count for c in page.items] == [2, 0]
    assert page.items[1].version is None and page.items[1].purl is None
    assert fake.calls[0][1]["includeMetrics"] == "true" and fake.calls[0][1]["pageNumber"] == 1
    third = svc.components(JUICE, page=2, page_size=2).items[0]
    assert third.name == "no-metrics" and third.vulnerability_count == 0                      # metrics missing: 0
    text = json.dumps([c.model_dump(mode="json") for c in page.items])
    assert "directDependencies" not in text and "yyyy" not in text


# ------------------------------------------------------------------ vulnerabilities
def test_one_object_per_pair_deduplicated_and_foreign_components_skipped():
    svc, _ = make()
    page = svc.vulnerabilities(JUICE, page_size=50)
    # The real sample has 6 objects but only 5 unique pairs (GHSA-qwph-... appears twice, like the real page: 101
    # objects, 97 unique). Added here: the same object once more (ignored), a second component on one vulnerability
    # (+1) and an object whose component belongs to another project (skipped): 5 + 1 = 6.
    assert page.total == 6
    keys = {(p.vulnerability.id, p.component.uuid) for p in page.items}
    assert len(keys) == 6 and all(p.vulnerability.id != "GHSA-foreign" for p in page.items)
    assert sum(1 for p in page.items if p.vulnerability.id == "GHSA-qwph-4952-7xr6") == 2       # two components
    assert any(p.component.name == "second-component" for p in page.items)
    ids = [p.id for p in page.items]
    assert len(set(ids)) == 6 and all(i.startswith(f"dt-{JUICE}-") for i in ids)
    assert all(p.id.endswith(p.vulnerability.id) for p in page.items)


def test_real_vulnerability_fields_severity_cvss_title_null_and_project():
    svc, _ = make()
    items = svc.vulnerabilities(JUICE, page_size=50).items
    by = {p.vulnerability.id: p for p in items}
    crit = by["GHSA-rg76-677x-56q9"]
    assert (crit.vulnerability.severity, crit.vulnerability.cvss, crit.vulnerability.source) == ("critical", 9.0, "GITHUB")
    assert crit.project.model_dump() == {"uuid": JUICE, "name": "demo-webapp/bkimminich/juice-shop", "version": "latest",
                                         "asset_id": "demo-webapp"}
    osv = by["ECHO-57b4-e1a8-8839"]                                  # OSV, UNASSIGNED, no title, no score, no vector
    assert (osv.vulnerability.severity, osv.vulnerability.cvss, osv.vulnerability.source) == ("unassigned", None, "OSV")
    assert items[0].vulnerability.severity == "critical" and items[-1].vulnerability.severity == "unassigned"   # sorted


def test_analysis_state_comes_from_the_findings_endpoint_in_lower_case():
    svc, _ = make()
    items = svc.vulnerabilities(JUICE, page_size=50).items
    by = {p.vulnerability.id: p for p in items}
    assert [p.analysis_state for p in items if p.vulnerability.id == "GHSA-qwph-4952-7xr6"] == ["false_positive"] * 2
    assert by["GHSA-rg76-677x-56q9"].analysis_state == "not_set"
    assert by["ECHO-57b4-e1a8-8839"].analysis_state == "not_set"                   # no finding for the pair
    svc2, _ = make(FakeDT(no_analysis=True))
    assert {p.analysis_state for p in svc2.vulnerabilities(JUICE, page_size=50).items} == {"not_set"}


def test_severity_filter_paging_and_totals():
    svc, _ = make()
    only = svc.vulnerabilities(JUICE, severity="unassigned", page_size=50)
    assert only.total == 1 and only.items[0].vulnerability.id == "ECHO-57b4-e1a8-8839"
    assert svc.vulnerabilities(JUICE, severity="info").total == 0
    all_ids = [p.id for p in svc.vulnerabilities(JUICE, page_size=50).items]
    walked = [p.id for n in range(1, 5) for p in svc.vulnerabilities(JUICE, page=n, page_size=2).items]
    assert walked == all_ids                                                              # no gap, no repeat
    with pytest.raises(ValidationFailed):
        svc.vulnerabilities(JUICE, severity="urgent")


def test_vulnerabilities_are_cached_per_project_with_a_short_ttl():
    now = [0.0]
    svc, fake = make(clock=lambda: now[0])
    svc.vulnerabilities(JUICE)
    first = n_calls(fake, "/api/v1/vulnerability")
    svc.vulnerabilities(JUICE, page=2)
    svc.vulnerabilities(JUICE, severity="high")
    assert n_calls(fake, "/api/v1/vulnerability") == first                                  # one load serves every page
    now[0] = 61.0
    svc.vulnerabilities(JUICE)
    assert n_calls(fake, "/api/v1/vulnerability") == 2 * first


def test_small_pages_are_used_for_the_heavy_endpoints():
    svc, fake = make()
    svc.vulnerabilities(JUICE)
    svc.components(JUICE, page_size=200)
    heavy = [c for c in fake.calls if c[0].startswith("/api/v1/vulnerability")]
    assert heavy and all(c[1]["pageSize"] == 25 for c in heavy)


def test_an_unknown_project_fails_before_the_heavy_calls():
    svc, fake = make()
    with pytest.raises(NotFound):
        svc.vulnerabilities("99999999-9999-4999-8999-999999999999")
    assert n_calls(fake, "/api/v1/vulnerability") == 0 and n_calls(fake, "/api/v1/finding") == 0


def test_output_never_contains_raw_payload_text():
    svc, _ = make(public_url="https://dt.example.org")
    text = json.dumps([p.model_dump(mode="json") for p in svc.vulnerabilities(JUICE, page_size=50).items])
    for forbidden in ("directDependencies", "helper-validator", "pkg:oci", "localhost", "lastInheritedRiskScore",
                      "references", "description"):
        assert forbidden not in text
    assert "https://dt.example.org/vulnerabilities/GITHUB/GHSA-rg76-677x-56q9" in text


def test_malformed_vulnerability_payloads_are_typed_errors():
    for mutate in (lambda v: v.pop("uuid"), lambda v: v.update(components="x"), lambda v: v["components"][0].pop("uuid")):
        fake = FakeDT()
        mutate(fake.vulns[0])
        svc, _ = make(fake)
        with pytest.raises(UpstreamUnavailable) as e:
            svc.vulnerabilities(JUICE)
        assert e.value.reason == "malformed"


def test_list_endpoint_must_return_a_list_and_a_total():
    class Odd:
        def __init__(self, body, headers):
            self.body, self.headers = body, headers

        def read(self, path, **p):
            return self.body, self.headers

    for body, headers in (({"not": "a list"}, {"X-Total-Count": "1"}),
                          ([{"uuid": "u", "name": "a/b"}] * 25, {})):       # a full page and no total header
        svc = D.DTrackDependencyService(Odd(body, headers), lambda: set(), clock=lambda: NOW)
        with pytest.raises(UpstreamUnavailable) as e:
            svc.projects(page_size=25)
        assert e.value.reason == "malformed"
    svc = D.DTrackDependencyService(Odd([{"uuid": "u", "name": "a/b"}], {}), lambda: set(), clock=lambda: NOW)
    assert svc.projects(page_size=25).total == 1                             # short first page: the total is known


def test_upstream_errors_pass_through_typed():
    class Down:
        def read(self, path, **p):
            raise UpstreamUnavailable("dependency_track", "timeout")

    svc = D.DTrackDependencyService(Down(), lambda: set(), clock=lambda: NOW)
    for call in (lambda: svc.projects(), lambda: svc.project(JUICE), lambda: svc.components(JUICE),
                 lambda: svc.vulnerabilities(JUICE)):
        with pytest.raises(UpstreamUnavailable) as e:
            call()
        assert (e.value.source, e.value.reason) == ("dependency_track", "timeout")


# ------------------------------------------------------------------ the client
SECRET, HOST = "KEY-SECRET-999", "dt.internal.example"


class Resp:
    def __init__(self, code=200, body=None, bad_json=False, headers=None):
        self.status_code, self._b, self._bad, self.headers = code, body, bad_json, headers or {}
        self.text = f"<html>{SECRET} {HOST}</html>"

    def json(self):
        if self._bad:
            raise ValueError(SECRET)
        return self._b


class Sess:
    def __init__(self, outcome):
        self.outcome, self.headers, self.verify, self.calls = outcome, {}, True, []

    def get(self, url, params=None, timeout=None):
        self.calls.append((url, params, timeout))
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


def client(outcome):
    c = ReadDTrackClient(f"https://{HOST}/", SECRET, True, 9)
    c.s = Sess(outcome)
    return c


def test_client_returns_body_and_headers():
    c = client(Resp(200, [{"a": 1}], headers={"X-Total-Count": "5"}))
    body, headers = c.read("/api/v1/project", pageSize=1, pageNumber=1)
    assert body == [{"a": 1}] and headers["X-Total-Count"] == "5"
    assert c.s.calls[0] == (f"https://{HOST}/api/v1/project", {"pageSize": 1, "pageNumber": 1}, 9)


@pytest.mark.parametrize("outcome,reason", [
    (requests.ConnectTimeout(HOST), "timeout"), (requests.ReadTimeout(), "timeout"),
    (requests.ConnectionError(HOST), "unreachable"), (Resp(401), "unauthorized"), (Resp(403), "forbidden"),
    (Resp(500), "error"), (Resp(200, bad_json=True), "malformed")])
def test_client_errors_are_typed_and_never_leak(outcome, reason):
    with pytest.raises(UpstreamUnavailable) as e:
        client(outcome).read("/api/v1/project")
    assert (e.value.source, e.value.reason) == ("dependency_track", reason)
    assert SECRET not in str(e.value) + repr(e.value) and HOST not in str(e.value) and e.value.__cause__ is None


def test_client_404_and_read_only():
    with pytest.raises(NotFound):
        client(Resp(404)).read("/api/v1/project/x")
    c = client(Resp(200, []))
    for call in (lambda: c.upload_bom("a", "b", "/tmp/x"), lambda: c.ensure_property("u", "g", "n", "v")):
        with pytest.raises(RuntimeError, match="read-only"):
            call()
    assert c.s.calls == []
    with pytest.raises(UpstreamUnavailable) as e:
        MissingDTClient().read("/x")
    assert e.value.reason == "not_configured"

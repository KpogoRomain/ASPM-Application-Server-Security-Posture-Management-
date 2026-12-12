"""Step A: DefectDojo findings adapter, on the owner's recorded samples (plus clearly synthetic variants)."""
from __future__ import annotations

import copy
import itertools
import json
from datetime import datetime, timezone

import pytest
from fakes import NAMES, FakeDojo, dataset, load

from aspm_api.adapters import dojo_findings as D
from aspm_api.adapters.dojo_index import DojoIndex, Resolved, split_engagement
from aspm_api.adapters.interfaces import FindingFilters, NotFound, UpstreamUnavailable, ValidationFailed

NOW = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)


def make(fake=None, public_url=None, ttl=300.0, clock=None):
    fake = fake or FakeDojo()
    t = clock or (lambda: 0.0)
    index = DojoIndex(fake, lambda: dict(NAMES), ttl=ttl, clock=t)
    svc = D.DojoFindingsService(fake, index, public_url=public_url, clock=lambda: NOW, mono=t)
    return svc, fake


def last_findings(fake):
    return [c[1] for c in fake.calls if c[0] == "/api/v2/findings/"][-1]


def raw(fid):
    return next(f for f in dataset() if f["id"] == fid)


RES_WAZUH = Resolved(2, "wazuh-prod", 1, "lab-network")


# ------------------------------------------------------------------ mapping on real records
def test_enriched_wazuh_finding_maps_every_field():
    f = D.map_finding(raw(54), RES_WAZUH, public_url=None, now=NOW)
    assert (f.id, f.external_id, f.source, f.origin) == ("dojo-54", "54", "defectdojo", "wazuh")
    assert (f.severity, f.original_severity, f.priority, f.status) == ("high", "high", "p1", "active")
    assert (f.asset.id, f.asset.name) == ("lab-network", "lab-network")
    assert (f.environment, f.engagement.id, f.engagement.name, f.test_id) == ("production", "2", "wazuh-prod", "2")
    assert f.cve == ["CVE-2026-96951"]
    assert (f.epss_score, f.epss_percentile, f.known_exploited) == (0.00976, 0.60851, True)
    assert str(f.kev_date) == "2026-10-13"
    assert f.component == "Microsoft Windows 10 Pro 10.0.19045.6466 10.0.19045.6466"
    assert f.remediation.startswith("Update Microsoft Windows 10 Pro")
    assert f.first_seen.isoformat() == "2026-11-08T06:18:31.196166+00:00"
    assert f.last_seen.isoformat() == "2026-11-08T06:18:29.128807+00:00"       # last_reviewed
    assert f.source_url is None and f.retrieved_at == NOW


def test_openvas_info_finding_has_no_cve_component_or_remediation():
    f = D.map_finding(raw(1), Resolved(1, "gvm-prod", 1, "lab-network"), public_url=None, now=NOW)
    assert (f.severity, f.original_severity, f.priority, f.origin, f.environment) == ("info", "info", "p5", "gvm",
                                                                                      "production")
    assert f.cve == [] and f.component is None and f.remediation is None and f.kev_date is None
    assert f.epss_score is None and f.known_exploited is False
    assert "CPE Inventory" in f.description


def test_source_url_only_from_the_public_url_and_never_localhost():
    r = copy.deepcopy(raw(54))
    r["url"] = "http://localhost:8080/finding/54"
    r["next"] = "http://localhost:8080/x"
    f = D.map_finding(r, RES_WAZUH, public_url="https://dojo.example.org", now=NOW)
    assert f.source_url == "https://dojo.example.org/finding/54"
    dumped = json.dumps(f.model_dump(mode="json"))
    assert "localhost" not in dumped
    assert D.map_finding(r, RES_WAZUH, public_url=None, now=NOW).source_url is None


def test_sev0_tag_gives_original_severity_only_while_it_is_ours():
    r = copy.deepcopy(raw(54))
    r.update(severity="Medium", tags=["prio:p1", "sev0:high"])        # we lowered/raised it, scanner said high
    r["severity"] = "Critical"                                         # severity that p1 maps to
    assert D.map_finding(r, RES_WAZUH, public_url=None, now=NOW).original_severity == "high"
    r["severity"] = "Low"                                              # someone changed it: the current value wins
    assert D.map_finding(r, RES_WAZUH, public_url=None, now=NOW).original_severity == "low"


def test_unresolved_test_gives_unknown_placeholders_not_a_crash():
    f = D.map_finding(raw(54), None, public_url=None, now=NOW)
    assert f.asset.name == "unknown" and f.environment is None and f.origin == "unknown"


def test_garbage_dates_and_numbers_do_not_break_mapping():
    r = copy.deepcopy(raw(54))
    r.update(created="not a date", last_reviewed=None, updated="2026-11-26T02:58:34Z", epss_score="x", kev_date="??")
    f = D.map_finding(r, RES_WAZUH, public_url=None, now=NOW)
    assert f.first_seen is None and f.last_seen.isoformat().startswith("2026-11-26") and f.epss_score is None
    assert f.kev_date is None


@pytest.mark.parametrize("flags,expected", [
    ({"duplicate": True, "false_p": True, "is_mitigated": True}, "duplicate"),
    ({"false_p": True, "out_of_scope": True}, "false_positive"),
    ({"out_of_scope": True, "risk_accepted": True}, "out_of_scope"),
    ({"risk_accepted": True, "is_mitigated": True}, "risk_accepted"),
    ({"is_mitigated": True}, "mitigated"),
    ({}, "active"),
])
def test_status_precedence(flags, expected):
    assert D.finding_status(flags) == expected


@pytest.mark.parametrize("name,expected", [
    ("gvm-prod", ("gvm", "production")), ("zap-preprod", ("zap", "preproduction")),
    ("dependency-track-prod", ("dependency_track", "production")),
    ("manual import", ("manual import", None)), ("zap-staging", ("zap-staging", None)), ("-prod", ("-prod", None)),
    ("", ("", None)),
])
def test_engagement_name_split(name, expected):
    assert split_engagement(name) == expected


def test_mapped_finding_conforms_to_the_contract():
    jsonschema = pytest.importorskip("jsonschema")
    from test_interfaces import _contract_path, _jsonschema, _keys_equal
    import yaml
    schema = yaml.safe_load(_contract_path().read_text())["components"]["schemas"]["Finding"]
    for fid in (1, 54, 100, 104):
        d = D.map_finding(raw(fid), RES_WAZUH, public_url="https://d.example", now=NOW).model_dump(mode="json")
        _keys_equal(d, schema)
        jsonschema.validate(d, _jsonschema(schema))


# ------------------------------------------------------------------ list: index use, filters, paging
def test_list_resolves_assets_without_one_call_per_finding():
    svc, fake = make()
    page = svc.list(FindingFilters(), page_size=200)
    assert page.total == len(dataset()) and len(page.items) == len(dataset())
    paths = [c[0] for c in fake.calls]
    assert paths.count("/api/v2/tests/") == 1 and paths.count("/api/v2/engagements/") == 1
    assert paths.count("/api/v2/findings/") == 1 and fake.product_get_count == 0
    svc.list(FindingFilters(), page_size=200)
    assert [c[0] for c in fake.calls].count("/api/v2/tests/") == 1          # index cached


def test_page_arithmetic_and_default_order_is_newest_first():
    svc, fake = make()
    p2 = svc.list(FindingFilters(), page=2, page_size=3)
    q = last_findings(fake)
    assert q["offset"] == 3 and q["limit"] == 3 and q["o"] == "-created"
    assert p2.page == 2 and p2.page_size == 3 and len(p2.items) == 3


def test_bad_paging_and_bad_sort_are_validation_errors():
    svc, _ = make()
    for kw in ({"page": 0}, {"page_size": 0}, {"page_size": 201}, {"sort": "title"}, {"sort": "-description"}):
        with pytest.raises(ValidationFailed):
            svc.list(FindingFilters(), **kw)


def ids(page):
    return [f.external_id for f in page.items]


def test_filter_status_follows_the_precedence_on_the_server_side():
    svc, _ = make()
    assert sorted(ids(svc.list(FindingFilters(status="duplicate"), page_size=50))) == ["105"]
    assert sorted(ids(svc.list(FindingFilters(status="false_positive"), page_size=50))) == ["103"]
    assert sorted(ids(svc.list(FindingFilters(status="risk_accepted"), page_size=50))) == ["104"]
    assert sorted(ids(svc.list(FindingFilters(status="mitigated"), page_size=50))) == ["102"]
    assert sorted(ids(svc.list(FindingFilters(status="active"), page_size=50))) == ["1", "100", "101", "2", "3", "54"]


def test_filters_asset_origin_environment_priority_severity_cve_kev_q():
    svc, fake = make()
    L = lambda **k: sorted(ids(svc.list(FindingFilters(**k), page_size=50)))
    assert L(asset="lab-network") == ["1", "100", "2", "3", "54"]
    assert L(asset="aspm-server") == ["101", "102", "103", "104", "105"]
    assert L(origin="wazuh") == ["100", "54"]
    assert L(origin="dependency_track", environment="production") == ["102"]
    assert L(environment="preproduction") == ["101", "103"]
    assert L(origin="zap", asset="lab-network") == []                      # no such engagement in that product
    assert L(priority="p1") == ["54"] and L(priority="p5") == ["1", "2", "3"]
    assert L(severity="critical") == ["101"] and L(severity="info") == ["1", "2", "3"]
    assert L(cve="cve-2026-96951") == ["100", "54"]
    assert L(kev=True) == ["54"] and "54" not in L(kev=False)
    assert L(q="synthetic 10") == ["100", "101", "102", "103", "104", "105"]
    assert L(asset="aspm-server", severity="low", status="false_positive") == ["103"]
    sent = [c[1] for c in fake.calls if c[0] == "/api/v2/findings/"]
    assert {"tags": "prio:p1"} .items() <= next(s for s in sent if s.get("tags") == "prio:p1").items()


def test_unknown_asset_or_origin_returns_an_empty_page_without_asking_for_findings():
    svc, fake = make()
    for f in (FindingFilters(asset="nope"), FindingFilters(origin="nope"), FindingFilters(environment="production",
                                                                                          origin="zap")):
        p = svc.list(f)
        assert p.items == [] and p.total == 0
    assert not [c for c in fake.calls if c[0] == "/api/v2/findings/"]


def test_filters_that_the_server_ignores_are_detected_not_returned():
    svc, _ = make(FakeDojo(ignore_unknown_filters=True))
    for f in (FindingFilters(severity="critical"), FindingFilters(asset="aspm-server"),
              FindingFilters(status="duplicate"), FindingFilters(priority="p1"), FindingFilters(kev=True),
              FindingFilters(cve="CVE-2026-96951"), FindingFilters(q="zzz")):
        with pytest.raises(UpstreamUnavailable) as e:
            svc.list(f, page_size=50)
        assert e.value.reason == "malformed"


# ------------------------------------------------------------------ sorting
def test_sort_severity_epss_and_first_seen_map_to_server_ordering():
    svc, fake = make()
    assert ids(svc.list(FindingFilters(), page_size=50, sort="severity"))[0] == "101"       # critical first
    svc.list(FindingFilters(), sort="-severity")
    assert last_findings(fake)["o"] == "-numerical_severity"
    svc.list(FindingFilters(), sort="epss_score")
    assert last_findings(fake)["o"] == "epss_score"
    svc.list(FindingFilters(), sort="-first_seen")
    assert last_findings(fake)["o"] == "-created"


def priority_order(page):
    return [f.priority for f in page.items]


def test_sort_priority_assembles_pages_from_buckets_across_boundaries():
    svc, _ = make()
    full = svc.list(FindingFilters(), page_size=50, sort="priority")
    assert priority_order(full) == ["p1", "p2", "p3", "p4", "p5", "p5", "p5", None, None, None]
    assert full.total == 10
    walked = list(itertools.chain.from_iterable(
        ids(svc.list(FindingFilters(), page=n, page_size=3, sort="priority")) for n in range(1, 5)))
    assert walked == ids(full)                                     # paging neither skips nor repeats
    desc = svc.list(FindingFilters(), page_size=50, sort="-priority")
    assert priority_order(desc) == [None, None, None, "p5", "p5", "p5", "p4", "p3", "p2", "p1"]  # reverse bucket order
    two = svc.list(FindingFilters(), page=2, page_size=3, sort="priority")
    assert priority_order(two) == ["p4", "p5", "p5"]


def test_sort_priority_with_a_filter_and_with_a_priority_filter():
    svc, fake = make()
    p = svc.list(FindingFilters(asset="aspm-server"), page_size=50, sort="priority")
    assert priority_order(p) == ["p3", "p4", None, None, None]
    n = len([c for c in fake.calls if c[0] == "/api/v2/findings/"])
    p = svc.list(FindingFilters(priority="p5"), page_size=50, sort="priority")
    assert len(p.items) == 3 and len([c for c in fake.calls if c[0] == "/api/v2/findings/"]) == n + 1   # one call


def test_priority_sort_fails_loudly_when_dojo_ignores_not_tags():
    svc, _ = make(FakeDojo(no_not_tags=True))
    with pytest.raises(UpstreamUnavailable) as e:
        svc.list(FindingFilters(), sort="priority")
    assert e.value.reason == "malformed"


# ------------------------------------------------------------------ get
def test_get_by_id():
    svc, fake = make()
    f = svc.get("dojo-54")
    assert f.id == "dojo-54" and f.asset.name == "lab-network"
    assert [c[0] for c in fake.calls if c[0].startswith("/api/v2/findings/")] == ["/api/v2/findings/54/"]


@pytest.mark.parametrize("bad", ["54", "dojo-", "dojo-x", "dt-1", "", "dojo-9999"])
def test_get_unknown_or_malformed_id_is_not_found(bad):
    svc, _ = make()
    with pytest.raises(NotFound):
        svc.get(bad)


# ------------------------------------------------------------------ summary
def test_summary_counts_unique_cve_per_asset_and_only_open_findings():
    svc, _ = make()
    s = svc.summary()
    # open: 1, 2, 3 (info, p5, no CVE) + {54,100} (same asset and CVE: ONE group, best p1, high, KEV) + 101 (critical,
    # no priority). 102 mitigated, 103 false positive, 104 risk accepted, 105 duplicate are not open.
    assert s.aggregation == "unique_cve_per_asset"
    assert s.open_total == 5
    assert s.by_priority.model_dump() == {"p1": 1, "p2": 0, "p3": 0, "p4": 0, "p5": 3, "unprioritized": 1}
    assert s.by_severity.model_dump() == {"critical": 1, "high": 1, "medium": 0, "low": 0, "info": 3}
    assert s.known_exploited == 1


def test_summary_is_cached_then_recomputed_after_the_ttl():
    now = [0.0]
    svc, fake = make(clock=lambda: now[0])
    svc.summary()
    n = len(fake.calls)
    svc.summary()
    assert len(fake.calls) == n
    now[0] = 301.0
    svc.summary()
    assert len(fake.calls) > n


def test_summary_walks_every_page():
    svc, fake = make()
    D.SUMMARY_PAGE, old = 2, D.SUMMARY_PAGE
    try:
        s = svc.summary()
    finally:
        D.SUMMARY_PAGE = old
    assert s.open_total == 5
    assert len([c for c in fake.calls if c[0] == "/api/v2/findings/"]) == 3      # 6 open findings / 2 per page


# ------------------------------------------------------------------ index
def test_index_miss_refreshes_once_then_looks_the_test_up_and_remembers_failures():
    now = [0.0]
    fake = FakeDojo()
    fake.tests = [t for t in fake.tests if t["id"] != 5]                  # test 5 appears "later"
    idx = DojoIndex(fake, lambda: dict(NAMES), ttl=1000, clock=lambda: now[0])
    assert idx.resolve(1).product_name == "lab-network"
    fake.tests.append({"id": 5, "engagement": 5})
    now[0] = 30.0                                                         # past the miss-refresh interval
    assert idx.resolve(5).engagement_name == "manual import"
    assert len([c for c in fake.calls if c[0] == "/api/v2/tests/"]) == 2   # initial load + one refresh
    assert idx.resolve(777) is None
    n = len(fake.calls)
    assert idx.resolve(777) is None and len(fake.calls) == n             # negative cache


def test_index_falls_back_to_a_product_lookup_when_the_asset_cache_is_empty_or_broken():
    fake = FakeDojo()
    idx = DojoIndex(fake, lambda: {}, ttl=1000)
    assert idx.resolve(1).product_name == "lab-network" and fake.product_get_count == 1
    idx.resolve(2)
    assert fake.product_get_count == 1                                      # remembered

    def broken():
        raise OSError("no file")
    assert DojoIndex(FakeDojo(), broken).resolve(3).product_name == "aspm-server"


def test_index_expires_after_the_ttl():
    now = [0.0]
    fake = FakeDojo()
    idx = DojoIndex(fake, lambda: dict(NAMES), ttl=60, clock=lambda: now[0])
    idx.resolve(1)
    now[0] = 61.0
    idx.resolve(1)
    assert len([c for c in fake.calls if c[0] == "/api/v2/tests/"]) == 2

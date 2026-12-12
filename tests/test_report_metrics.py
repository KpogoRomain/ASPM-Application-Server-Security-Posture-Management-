"""Phase 8 metrics: every expected number below was counted by hand."""
from datetime import date, datetime, timezone

import pytest

from aspm import report_metrics as M

AS_OF = date(2026, 10, 28)
NOW = datetime(2026, 10, 28, 9, 0, tzinfo=timezone.utc)


def f(i, sev, tags, d, asset="a", **kw):
    base = {"id": i, "title": f"finding {i}", "severity": sev, "tags": tags, "date": d,
            "active": True, "duplicate": False, "false_p": False, "out_of_scope": False,
            "is_mitigated": False, "mitigated": None, "known_exploited": False, "asset": asset}
    base.update(kw)
    return base


def closed(i, sev, tags, d, m, asset="a", **kw):
    return f(i, sev, tags, d, asset, active=False, is_mitigated=True,
             mitigated=m + "T10:00:00Z", **kw)


@pytest.fixture
def data():
    return [
        f(1, "High", ["prio:p1"], "2026-10-10", "a", known_exploited=True),   # open P1, KEV, 18d > 7d
        f(2, "Medium", ["prio:p3"], "2026-08-01", "b"),                       # open P3, 88d <= 90d
        f(3, "Low", ["prio:p4"], "2026-01-01", "b"),                          # open P4, 300d > 180d
        f(4, "Info", ["prio:p5"], "2026-09-01", "a"),                         # open P5, no SLA
        f(5, "High", ["prio:p2"], "2026-10-20", "a"),                         # open P2, 8d <= 30d
        closed(6, "Critical", ["prio:p1"], "2026-07-10", "2026-07-20"),       # fixed in 10 d (Q3)
        f(7, "High", ["prio:p2"], "2026-09-01", duplicate=True),              # excluded
        f(8, "High", ["prio:p2"], "2026-09-01", false_p=True),                # excluded
        closed(9, "Medium", ["prio:p3"], "2026-09-15", "2026-09-30"),         # fixed in 15 d (Q3)
        closed(10, "Low", ["prio:p4"], "2026-06-15", "2026-10-02"),           # fixed in Q4
    ]


def test_periods():
    q = M.make_period("quarter", AS_OF)
    assert (q.start, q.end, q.quarter, q.year) == (date(2026, 7, 1), date(2026, 9, 30), 3, 2026)
    assert M.make_period("quarter", date(2027, 1, 5)).end == date(2026, 12, 31)
    assert M.make_period("quarter", date(2027, 4, 10)).previous().end == date(2026, 12, 31)
    d = M.make_period("90d", AS_OF)
    assert (d.start, d.days) == (date(2026, 7, 31), 90)
    assert d.previous().end == date(2026, 7, 30) and d.previous().days == 90
    with pytest.raises(ValueError):
        M.make_period("year", AS_OF)


def test_open_and_bands(data):
    op = M.open_findings(data)
    assert sorted(x["id"] for x in op) == [1, 2, 3, 4, 5]
    assert M.counts_by_band(op) == {1: 1, 2: 1, 3: 1, 4: 1, 5: 1}
    assert len(M.kev_open(op)) == 1


def test_band_falls_back_to_severity():
    assert M.band({"severity": "Critical", "tags": []}) == 1
    assert M.band({"severity": "Low", "tags": ["x", "prio:p5"]}) == 5
    assert M.band({"severity": "Informational"}) == 5
    assert M.band({"severity": "weird", "tags": ["prio:p9"]}) == 5      # invalid tag ignored


def test_sla_and_breaches(data):
    op = M.open_findings(data)
    assert M.breaches_by_band(op, AS_OF) == {1: 1, 2: 0, 3: 0, 4: 1, 5: 0}
    assert M.sla_status(op[1], AS_OF) == {"status": "within", "age": 88, "sla": 90, "days_left": 2}
    assert M.sla_status(op[3], AS_OF)["status"] == "none"
    s = M.sla_compliance(op, AS_OF)
    assert (s["total"], s["breached"], s["within"], s["pct"]) == (4, 2, 2, 50.0)
    assert M.sla_compliance([], AS_OF)["pct"] == 100.0


def test_ageing(data):
    assert M.ageing(M.open_findings(data), AS_OF) == {30: 3, 60: 2, 90: 1}


def test_period_flows_mttr(data):
    q = M.make_period("quarter", AS_OF)                                # 2026-07-01 .. 09-30
    assert sorted(x["id"] for x in M.opened_in_period(data, q)) == [2, 4, 6, 9]
    cl = M.closed_in_period(data, q)
    assert sorted(x["id"] for x in cl) == [6, 9]
    mt = M.mttr_by_band(cl)
    assert mt["by_band"] == {1: 10.0, 2: None, 3: 15.0, 4: None, 5: None}
    assert mt["overall"] == 12.5
    cs = M.closed_within_sla(cl)
    assert (cs["total"], cs["within"], cs["pct"]) == (2, 1, 50.0)       # P1 took 10d > 7d
    flow = M.month_flow(data, q)
    assert [(r["month"], r["opened"], r["closed"]) for r in flow] == [(7, 1, 1), (8, 1, 0), (9, 2, 1)]


def test_open_at_reconstruction(data):
    assert sorted(x["id"] for x in M.open_at(data, date(2026, 9, 30))) == [2, 3, 4, 10]
    assert sorted(x["id"] for x in M.open_at(data, date(2026, 6, 30))) == [3, 10]
    # at as_of the reconstruction agrees with the live open count
    assert sorted(x["id"] for x in M.open_at(data, AS_OF)) == [1, 2, 3, 4, 5]


def test_month_ends_and_trend(data):
    assert M.month_ends(AS_OF, 3) == [date(2026, 8, 31), date(2026, 9, 30), AS_OF]
    assert M.month_ends(date(2026, 2, 10), 3) == [date(2025, 12, 31), date(2026, 1, 31),
                                                  date(2026, 2, 10)]
    last = M.trend_by_severity(data, AS_OF, 3)[-1]
    assert (last["high"], last["medium"], last["low"], last["info"], last["total"]) == (2, 1, 1, 1, 5)


def test_assets_at_risk_ordering(data):
    info = {"a": {"criticality": "High", "weight": 5, "kind": "app"},
            "b": {"criticality": "Medium", "weight": 2, "kind": "app"},
            "c": {"criticality": "High", "weight": 3, "kind": "app"}}
    rows = M.assets_at_risk(M.open_findings(data), info, {"a": date(2026, 10, 1)}, AS_OF)
    assert [r["asset"] for r in rows] == ["a", "b", "c"]
    a, b, c = rows
    assert (a["open"], a["p1"], a["p2"], a["kev"], a["breaches"]) == (3, 1, 1, 1, 1)
    assert (b["open"], b["breaches"], b["kev"]) == (2, 1, 0)
    assert c["open"] == 0 and a["last_scan"] == date(2026, 10, 1) and b["last_scan"] is None


def test_top_risks_order(data):
    top = M.top_risks(M.open_findings(data), AS_OF)
    assert [t["band"] for t in top] == [1, 2, 3, 4, 5]
    assert top[0]["kev"] and top[0]["sla_status"] == "breached" and top[0]["asset"] == "a"
    assert len(M.top_risks(M.open_findings(data), AS_OF, 2)) == 2


def test_coverage():
    jobs = [
        {"asset": "a", "tool": "nuclei", "target": "x", "every_days": 3,
         "last_success": datetime(2026, 10, 26, tzinfo=timezone.utc)},       # 2d <= 6d  ok
        {"asset": "a", "tool": "zap", "target": "x", "every_days": 14,
         "last_success": datetime(2026, 9, 20, tzinfo=timezone.utc)},        # 38d > 28d stale
        {"asset": "a", "tool": "trivy", "target": "i", "every_days": 7, "last_success": None},
        {"asset": "b", "tool": "trivy", "target": "i", "every_days": 7,
         "last_success": datetime(2026, 10, 25)},                            # naive -> treated UTC
    ]
    c = M.coverage(jobs, NOW)
    assert [r["state"] for r in c["rows"]] == ["ok", "stale", "never", "ok"]
    assert (c["total"], c["ok"], c["pct"]) == (4, 2, 50.0)
    assert c["sbom"] == {"total": 2, "ok": 1}
    assert M.coverage([], NOW)["pct"] is None


def test_status_rule(data):
    op = M.open_findings(data)
    st = M.overall_status(op, AS_OF, 100.0)
    assert st["status"] == "RED"
    assert {r["code"]: r["n"] for r in st["reasons"]} == {"kev_open": 1, "p1_breach": 1}
    only_p2 = [f(1, "High", ["prio:p2"], "2026-08-01")]                    # 88d > 30d
    assert M.overall_status(only_p2, AS_OF, 100.0) == {"status": "AMBER",
                                                       "reasons": [{"code": "p2_breach", "n": 1}]}
    assert M.overall_status([], AS_OF, 89.9)["reasons"] == [{"code": "coverage_low", "n": 89.9}]
    assert M.overall_status([], AS_OF, 90.0)["status"] == "GREEN"
    assert M.overall_status([], AS_OF, None)["status"] == "GREEN"          # no jobs: nothing to flag
    kev_only = [f(1, "Low", ["prio:p5"], "2026-10-27", known_exploited=True)]
    assert M.overall_status(kev_only, AS_OF, 100.0)["status"] == "RED"


def test_build_report(data):
    info = {"a": {"criticality": "High", "weight": 5, "kind": "app"},
            "b": {"criticality": "Medium", "weight": 2, "kind": "app"}}
    r = M.build_report(findings=data, assets_info=info, jobs=[], last_scan={}, failed_runs=[],
                       as_of=AS_OF, now=NOW, period=M.make_period("quarter", AS_OF))
    assert r["headline"] == {"open": 5, "open_p1p2": 2, "kev": 1, "sla_pct": 50.0,
                             "coverage_pct": None}
    assert r["status"]["status"] == "RED"
    assert (r["opened"], r["closed"]) == (4, 2)
    assert r["approx"]["crit_high_now"] == 0 and r["approx"]["delta"] == 0
    assert r["ageing"] == {30: 3, 60: 2, 90: 1} and r["breaches_total"] == 2


def test_parity_with_enrich_is_open(data):
    enrich = pytest.importorskip("aspm.enrich")
    for x in data + [f(11, "Low", [], "2026-01-01", out_of_scope=True), {"active": False}, {}]:
        assert M.is_open(x) == enrich.is_open(x)


# ----------------------------------------------------------------- monthly reports
def test_month_periods():
    m = M.make_period("month", AS_OF)                                    # last completed month = Sep
    assert (m.start, m.end, m.year, m.month, m.quarter) == (date(2026, 9, 1), date(2026, 9, 30),
                                                            2026, 9, None)
    assert m.days == 30
    assert M.make_period("month", date(2027, 1, 5)).start == date(2026, 12, 1)       # year boundary
    assert M.make_period("month", date(2027, 3, 10)).end == date(2027, 2, 28)
    assert M.make_period("month", date(2028, 3, 10)).end == date(2028, 2, 29)        # leap year
    assert (m.previous().start, m.previous().end) == (date(2026, 8, 1), date(2026, 8, 31))
    jan = M.make_period("month", date(2027, 2, 3))                                   # January 2027
    assert (jan.previous().year, jan.previous().month) == (2026, 12)


def test_monthly_flow_window_shows_six_months(data):
    p = M.make_period("month", AS_OF)                                    # September 2026
    w = M.flow_window(p)
    assert (w.start, w.end) == (date(2026, 4, 1), date(2026, 9, 30))
    rows = M.month_flow(data, w)
    assert [(r["month"], r["opened"], r["closed"]) for r in rows] == [
        (4, 0, 0), (5, 0, 0), (6, 1, 0), (7, 1, 1), (8, 1, 0), (9, 2, 1)]
    q = M.make_period("quarter", AS_OF)
    assert M.flow_window(q) is q                                         # other periods unchanged


def test_build_report_for_a_month(data):
    info = {"a": {"criticality": "High", "weight": 5, "kind": "app"},
            "b": {"criticality": "Medium", "weight": 2, "kind": "app"}}
    r = M.build_report(findings=data, assets_info=info, jobs=[], last_scan={}, failed_runs=[],
                       as_of=AS_OF, now=NOW, period=M.make_period("month", AS_OF))
    assert (r["opened"], r["closed"]) == (2, 1)                          # ids 4, 9 opened; id 9 closed
    assert len(r["flow"]) == 6 and r["flow"][-1]["month"] == 9
    assert r["previous"].month == 8

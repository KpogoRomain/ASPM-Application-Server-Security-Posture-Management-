"""Phase 8 collectors: Dojo findings -> assets, run history -> coverage inputs, DT metrics."""
from datetime import date, datetime, timezone
from types import SimpleNamespace

from aspm import report_data as D
from aspm.report_metrics import Period
from aspm.state import connect, insert_run


class FakeDojo:
    def __init__(self):
        self.engagements = [{"id": 10, "product": 1}, {"id": 11, "product": 2},
                            {"id": 12, "product": 99}]
        self.tests = [{"id": 100, "engagement": 10}, {"id": 101, "engagement": 11},
                      {"id": 102, "engagement": 12}]
        self.findings = [{"id": 1, "test": 100, "severity": "High"},
                         {"id": 2, "test": 101, "severity": "Low"},
                         {"id": 3, "test": 102, "severity": "High"},     # unmanaged product
                         {"id": 4, "test": 555, "severity": "High"}]     # unknown test

    def paged(self, path, **params):
        yield from {"/api/v2/engagements/": self.engagements, "/api/v2/tests/": self.tests,
                    "/api/v2/findings/": self.findings}[path]


def asset(i, name, crit="High", weight=4, kind="web"):
    return SimpleNamespace(id=i, name=name, criticality=crit, criticality_weight=weight, kind=kind)


ASSETS = [asset(1, "site"), asset(2, "api", "Low", 2, "api")]


def test_findings_are_tagged_with_their_asset_and_unmanaged_are_dropped():
    got = D.collect_findings(FakeDojo(), ASSETS)
    assert [(f["id"], f["asset"]) for f in got] == [(1, "site"), (2, "api")]


def test_assets_info():
    assert D.assets_info(ASSETS) == {
        "site": {"criticality": "High", "weight": 4, "kind": "web"},
        "api": {"criticality": "Low", "weight": 2, "kind": "api"}}


def _run(conn, asset, tool, status, finished, target="t", profile="p"):
    insert_run(conn, asset=asset, tool=tool, profile=profile, target=target, status=status,
               started=finished, finished=finished)


def test_run_history_collectors(tmp_path):
    conn = connect(tmp_path / "state.db")
    _run(conn, "site", "nuclei", "success", "2026-09-01T10:00:00+00:00")
    _run(conn, "site", "nuclei", "success", "2026-10-20T10:00:00+00:00")
    _run(conn, "site", "zap", "failed", "2026-09-10T10:00:00+00:00")
    _run(conn, "site", "zap", "timeout", "2026-09-20T10:00:00+00:00")
    _run(conn, "site", "zap", "failed", "2026-10-05T10:00:00+00:00")        # outside the period
    _run(conn, "api", "trivy", "success", "2026-09-30T23:59:00+00:00")
    assert D.last_scans(conn) == {"site": date(2026, 10, 20), "api": date(2026, 9, 30)}
    failed = D.failed_runs(conn, date(2026, 7, 1), date(2026, 9, 30))
    assert failed == [{"asset": "site", "tool": "zap", "n": 2, "last": date(2026, 9, 20)}]
    jobs = [SimpleNamespace(asset=SimpleNamespace(name="site"), tool="nuclei", profile="p",
                            target="t", every_s=3 * 86400)]
    rows = D.job_rows(conn, jobs)
    assert rows[0]["every_days"] == 3.0 and rows[0]["asset"] == "site"
    assert rows[0]["last_success"] == datetime(2026, 10, 20, 10, tzinfo=timezone.utc)


def test_failed_runs_includes_last_day_of_period(tmp_path):
    conn = connect(tmp_path / "s.db")
    _run(conn, "site", "zap", "failed", "2026-09-30T22:00:00+00:00")
    assert D.failed_runs(conn, date(2026, 7, 1), date(2026, 9, 30))[0]["n"] == 1


class FakeDT:
    def __init__(self, status=200, body=None, boom=False):
        self.status, self.body, self.boom = status, body, boom

    def _call(self, method, path, **kw):
        if self.boom:
            raise RuntimeError("down")
        return SimpleNamespace(status_code=self.status, json=lambda: self.body)


def test_dt_metrics():
    assert D.dt_metrics(None) is None
    body = {"projects": 3, "vulnerableProjects": 1, "components": 80, "vulnerableComponents": 4,
            "vulnerabilities": 9, "critical": 1, "high": 2, "medium": 3, "low": 3}
    m = D.dt_metrics(FakeDT(body=body))
    assert m["components"] == 80 and m["vulnerable_components"] == 4 and m["vulnerable_projects"] == 1
    assert D.dt_metrics(FakeDT(status=403))["error"] == "HTTP 403"
    assert "RuntimeError" in D.dt_metrics(FakeDT(boom=True))["error"]       # never raises


def test_freshness(tmp_path):
    conn = connect(tmp_path / "s.db")
    now = datetime(2026, 10, 28, tzinfo=timezone.utc)
    f = D.freshness(conn, now)
    assert f["dojo"] == now and f["enrichment"] is None and f["feeds"] == {}
    conn.execute("INSERT INTO feed_state(feed, fetched_at, checksum, record_count) "
                 "VALUES('kev','2026-10-27T06:00:00+00:00','x',1)")
    conn.execute("INSERT INTO enrich_state(finding_id, updated) VALUES(1,'2026-10-28T06:00:00+00:00')")
    conn.commit()
    f = D.freshness(conn, now)
    assert f["feeds"]["kev"] == datetime(2026, 10, 27, 6, tzinfo=timezone.utc)
    assert f["enrichment"] == datetime(2026, 10, 28, 6, tzinfo=timezone.utc)


def _f(name, ver, sev, suppressed=False):
    return {"component": {"name": name, "version": ver}, "vulnerability": {"severity": sev},
            "analysis": {"isSuppressed": suppressed}}


def test_top_components_ranking_and_suppression():
    got = D.top_components({
        "web 1.0": [_f("log4j-core", "2.14.1", "CRITICAL"), _f("log4j-core", "2.14.1", "HIGH"),
                    _f("lodash", "4.17.15", "HIGH"), _f("lodash", "4.17.15", "HIGH"),
                    _f("ignored", "1", "CRITICAL", suppressed=True)],
        "api 2.0": [_f("lodash", "4.17.15", "MEDIUM"), _f("openssl", "3.0.2", "LOW"),
                    _f("weird", "0", "UNASSIGNED")]}, n=3)
    assert [(c["name"], c["project"]) for c in got] == [
        ("log4j-core", "web 1.0"), ("lodash", "web 1.0"), ("lodash", "api 2.0")]
    assert got[0]["critical"] == 1 and got[0]["high"] == 1 and got[0]["total"] == 2
    assert got[1]["high"] == 2
    all_rows = D.top_components({"p": [_f("weird", "0", "UNASSIGNED")]})
    assert all_rows[0]["total"] == 1 and all_rows[0]["critical"] == 0     # counted, no severity bucket
    assert D.top_components({}) == []


class RoutedDT:
    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def _call(self, method, path, **kw):
        self.calls.append(path)
        status, body = self.routes[path]
        return SimpleNamespace(status_code=status, json=lambda: body)


def test_dt_metrics_includes_top_components_only_when_something_is_vulnerable():
    metrics = {"projects": 1, "vulnerableProjects": 1, "components": 5, "vulnerableComponents": 2,
               "vulnerabilities": 3, "critical": 1, "high": 2, "medium": 0, "low": 0}
    dt = RoutedDT({"/api/v1/metrics/portfolio/current": (200, metrics),
                   "/api/v1/project": (200, [{"uuid": "u1", "name": "web", "version": "1.0"},
                                             {"uuid": "u2", "name": "old", "active": False}]),
                   "/api/v1/finding/project/u1": (200, [_f("log4j-core", "2.14.1", "CRITICAL")])})
    m = D.dt_metrics(dt)
    assert m["top"] == [{"name": "log4j-core", "version": "2.14.1", "project": "web 1.0",
                         "critical": 1, "high": 0, "medium": 0, "low": 0, "total": 1}]
    assert "/api/v1/finding/project/u2" not in dt.calls                     # inactive project skipped
    clean = dict(metrics, vulnerableComponents=0)
    dt2 = RoutedDT({"/api/v1/metrics/portfolio/current": (200, clean)})
    assert D.dt_metrics(dt2)["top"] == [] and dt2.calls == ["/api/v1/metrics/portfolio/current"]


def test_dt_top_failure_never_breaks_the_report():
    metrics = {"vulnerableComponents": 4}
    dt = RoutedDT({"/api/v1/metrics/portfolio/current": (200, metrics),
                   "/api/v1/project": (500, None)})
    assert D.dt_metrics(dt)["top"] == []

"""Collect the raw inputs of the executive report (phase 8) and hand them to report_metrics.

Sources: Dojo API (findings, products), Dependency-Track API (portfolio metrics), the
orchestrator SQLite (run history -> coverage, last scan, failed scans). Wazuh arrives with 6d
(`wazuh` stays None until then and the report says so).
Nothing here computes a metric: see report_metrics.
"""
from __future__ import annotations

import logging
from datetime import date, datetime, timedelta, timezone
from typing import Any, Optional

from .state import job_history

log = logging.getLogger("aspm.report")


def _dt(s: Any) -> Optional[datetime]:
    if not s:
        return None
    try:
        d = datetime.fromisoformat(str(s))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def collect_findings(dojo, assets) -> list[dict]:
    """Every finding (active or not) of every managed product, tagged with its asset name.
    Product of a finding = test -> engagement -> product, same lookups as the enrichment."""
    by_id = {a.id: a for a in assets}
    eng_product = {e["id"]: e["product"] for e in dojo.paged("/api/v2/engagements/")}
    test_product = {t["id"]: eng_product.get(t["engagement"]) for t in dojo.paged("/api/v2/tests/")}
    out = []
    for f in dojo.paged("/api/v2/findings/"):
        a = by_id.get(test_product.get(f.get("test")))
        if a is not None:
            g = dict(f)
            g["asset"] = a.name
            out.append(g)
    return out


def assets_info(assets) -> dict[str, dict]:
    return {a.name: {"criticality": a.criticality, "weight": a.criticality_weight, "kind": a.kind}
            for a in assets}


def job_rows(conn, jobs) -> list[dict]:
    """One row per scheduled job (scheduler.expand_jobs) with its last success."""
    rows = []
    for j in jobs:
        h = job_history(conn, j.asset.name, j.tool, j.profile, j.target)
        rows.append({"asset": j.asset.name, "tool": j.tool, "target": j.target,
                     "every_days": j.every_s / 86400.0, "last_success": h["last_success"]})
    return rows


def last_scans(conn) -> dict[str, Optional[date]]:
    out = {}
    for r in conn.execute("SELECT asset, MAX(finished) AS last FROM runs "
                          "WHERE status='success' GROUP BY asset"):
        d = _dt(r["last"])
        out[r["asset"]] = d.date() if d else None
    return out


def failed_runs(conn, start: date, end: date) -> list[dict]:
    rows = conn.execute(
        "SELECT asset, tool, COUNT(*) AS n, MAX(finished) AS last FROM runs "
        "WHERE status IN ('failed','timeout') AND finished >= ? AND finished < ? "
        "GROUP BY asset, tool ORDER BY n DESC, asset, tool",
        (start.isoformat(), (end + timedelta(days=1)).isoformat())).fetchall()
    return [{"asset": r["asset"], "tool": r["tool"], "n": r["n"],
             "last": (_dt(r["last"]).date() if _dt(r["last"]) else None)} for r in rows]


_DT_SEV = ("critical", "high", "medium", "low")


def top_components(findings_by_project: dict, n: int = 5) -> list[dict]:
    """Rank components by known vulnerabilities (critical, then high, then total).
    Input: {project name: [DT finding, ...]}; suppressed findings are ignored.
    [VERIFY] DT finding shape: {component: {name, version}, vulnerability: {severity},
    analysis: {isSuppressed}}."""
    agg: dict[tuple, dict] = {}
    for project, fs in findings_by_project.items():
        for f in fs:
            if (f.get("analysis") or {}).get("isSuppressed"):
                continue
            comp, vul = f.get("component") or {}, f.get("vulnerability") or {}
            key = (project, comp.get("name"), comp.get("version"))
            row = agg.setdefault(key, {"name": comp.get("name") or "?", "version": comp.get("version") or "",
                                       "project": project, "critical": 0, "high": 0, "medium": 0,
                                       "low": 0, "total": 0})
            row["total"] += 1
            sev = str(vul.get("severity") or "").lower()
            if sev in _DT_SEV:
                row[sev] += 1
    rows = sorted(agg.values(), key=lambda r: (-r["critical"], -r["high"], -r["total"], r["name"],
                                               r["project"]))
    return rows[:n]


def dt_top(dtrack, n: int = 5, max_projects: int = 50) -> list[dict]:
    """Top vulnerable components across active projects; [] on any problem.
    [VERIFY] GET /api/v1/project and GET /api/v1/finding/project/{uuid} on DT 4.14."""
    try:
        r = dtrack._call("GET", "/api/v1/project", params={"pageSize": max_projects, "pageNumber": 1})
        if r.status_code != 200:
            return []
        by_project = {}
        for p in r.json():
            if p.get("active") is False:
                continue
            fr = dtrack._call("GET", f"/api/v1/finding/project/{p['uuid']}",
                              params={"suppressed": "false"})
            if fr.status_code == 200:
                label = p.get("name", "?") + (f" {p['version']}" if p.get("version") else "")
                by_project[label] = fr.json()
        return top_components(by_project, n)
    except Exception as e:
        log.warning("Dependency-Track component ranking unavailable: %s", e)
        return []


def dt_metrics(dtrack) -> Optional[dict]:
    """Portfolio numbers from Dependency-Track, or {'error': ...}; None when DT is not set up.
    [VERIFY] GET /api/v1/metrics/portfolio/current on 4.14 (field names below)."""
    if dtrack is None:
        return None
    try:
        r = dtrack._call("GET", "/api/v1/metrics/portfolio/current")
        if r.status_code != 200:
            return {"error": f"HTTP {r.status_code}"}
        m = r.json()
        out = {"projects": m.get("projects"), "vulnerable_projects": m.get("vulnerableProjects"),
                "components": m.get("components"),
                "vulnerable_components": m.get("vulnerableComponents"),
                "vulnerabilities": m.get("vulnerabilities"),
                "critical": m.get("critical"), "high": m.get("high"),
                "medium": m.get("medium"), "low": m.get("low")}
        out["top"] = dt_top(dtrack) if (out["vulnerable_components"] or 0) > 0 else []
        return out
    except Exception as e:                              # DT down must not block the report
        log.warning("Dependency-Track metrics unavailable: %s", e)
        return {"error": f"{type(e).__name__}: {e}"}


def freshness(conn, now: datetime) -> dict:
    """Timestamps shown in the method appendix so readers know how current the data is."""
    row = conn.execute("SELECT MAX(updated) AS u FROM enrich_state").fetchone()
    feeds = {r["feed"]: _dt(r["fetched_at"]) for r in conn.execute(
        "SELECT feed, fetched_at FROM feed_state")}
    return {"dojo": now, "enrichment": _dt(row["u"]) if row else None, "feeds": feeds}


def collect(*, dojo, conn, assets, jobs, period, now: datetime, dtrack=None) -> dict:
    """Keyword arguments for report_metrics.build_report (minus as_of/now/period)."""
    return dict(findings=collect_findings(dojo, assets), assets_info=assets_info(assets),
                jobs=job_rows(conn, jobs), last_scan=last_scans(conn),
                failed_runs=failed_runs(conn, period.start, period.end),
                dt=dt_metrics(dtrack), wazuh=None, freshness=freshness(conn, now))

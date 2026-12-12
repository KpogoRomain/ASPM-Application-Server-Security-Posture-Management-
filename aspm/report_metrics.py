"""Executive-report metrics (phase 8). Pure functions over plain dicts: no I/O, no pydantic.

Definitions follow docs/ASPM_03 section 6.4-6.7:
  open        active, not duplicate, not false positive, not out of scope, not mitigated
  SLA         by ASPM priority band from the discovery date: P1 7d, P2 30d, P3 90d, P4 180d, P5 none
  breach      open finding older than its SLA
  MTTR        mean (mitigated - discovered) in days of findings closed in the period, per band
  coverage    % of scheduled jobs whose last success is within 2x their cadence
  status      RED: any open KEV or P1 past SLA | AMBER: any P2 past SLA or coverage < 90 % | GREEN
  trends      reconstructed from finding dates, by ORIGINAL SEVERITY only (bands cannot be
              reconstructed for the past), labelled "approximate" in the report

A finding is a Dojo API dict. Keys used: severity, tags, date, created, mitigated, is_mitigated,
active, duplicate, false_p, out_of_scope, known_exploited, title, and `asset` (name, added by
the collector).
"""
from __future__ import annotations

import calendar
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from typing import Any, Iterable, Optional

SLA_DAYS: dict[int, Optional[int]] = {1: 7, 2: 30, 3: 90, 4: 180, 5: None}
SEVERITIES = ("critical", "high", "medium", "low", "info")
_SEV_RANK = {s: i + 1 for i, s in enumerate(SEVERITIES)}
BANDS = (1, 2, 3, 4, 5)
COVERAGE_FACTOR = 2
COVERAGE_AMBER_BELOW = 90.0
AGEING_DAYS = (30, 60, 90)
TOP_RISKS = 10


# ------------------------------------------------------------------ basics
def to_date(v: Any) -> Optional[date]:
    if v is None or v == "":
        return None
    if isinstance(v, datetime):
        return v.date()
    if isinstance(v, date):
        return v
    try:
        return date.fromisoformat(str(v).strip()[:10])
    except ValueError:
        return None


def excluded(f: dict) -> bool:
    """Never counted anywhere: duplicates, false positives, out of scope."""
    return bool(f.get("duplicate") or f.get("false_p") or f.get("out_of_scope"))


def is_open(f: dict) -> bool:
    """Same rule as aspm.enrich.is_open (parity is checked by a test)."""
    return bool(f.get("active")) and not (f.get("duplicate") or f.get("false_p")
                                          or f.get("out_of_scope") or f.get("is_mitigated"))


def severity(f: dict) -> str:
    s = str(f.get("severity") or "info").strip().lower()
    if s in ("informational", "none", ""):
        return "info"
    return s if s in _SEV_RANK else "info"


def band(f: dict) -> int:
    """Priority band 1-5 from the prio:pN tag; falls back to the severity rank
    (critical=P1 ... info=P5) for findings the enrichment has not scored yet."""
    for t in f.get("tags") or []:
        t = str(t).strip().lower()
        if t.startswith("prio:p") and t[6:].isdigit() and 1 <= int(t[6:]) <= 5:
            return int(t[6:])
    return _SEV_RANK[severity(f)]


def discovered(f: dict) -> Optional[date]:
    return to_date(f.get("date")) or to_date(f.get("created"))


def mitigated_date(f: dict) -> Optional[date]:
    return to_date(f.get("mitigated"))


def age_days(f: dict, as_of: date) -> int:
    d = discovered(f)
    return max(0, (as_of - d).days) if d else 0


def sla_status(f: dict, as_of: date) -> dict:
    r = band(f)
    sla = SLA_DAYS[r]
    age = age_days(f, as_of)
    if sla is None:
        return {"status": "none", "age": age, "sla": None, "days_left": None}
    left = sla - age
    return {"status": "breached" if left < 0 else "within", "age": age, "sla": sla,
            "days_left": left}


# ------------------------------------------------------------------ period
@dataclass(frozen=True)
class Period:
    kind: str                      # "quarter" | "month" | "90d"
    start: date
    end: date
    year: Optional[int] = None     # quarter and month
    quarter: Optional[int] = None  # quarter only (1-4)
    month: Optional[int] = None    # month only (1-12)

    @property
    def days(self) -> int:
        return (self.end - self.start).days + 1

    def previous(self) -> "Period":
        if self.kind == "quarter":
            q, y = (self.quarter - 1, self.year) if self.quarter > 1 else (4, self.year - 1)
            return _quarter(y, q)
        if self.kind == "month":
            y, m = (self.year, self.month - 1) if self.month > 1 else (self.year - 1, 12)
            return _month(y, m)
        end = self.start - timedelta(days=1)
        return Period("90d", end - timedelta(days=self.days - 1), end)


def _quarter(year: int, q: int) -> Period:
    last_month = 3 * q
    return Period("quarter", date(year, 3 * (q - 1) + 1, 1),
                  date(year, last_month, calendar.monthrange(year, last_month)[1]), year, q)


def _month(year: int, month: int) -> Period:
    return Period("month", date(year, month, 1),
                  date(year, month, calendar.monthrange(year, month)[1]), year, None, month)


def make_period(kind: str, as_of: date) -> Period:
    """quarter = the last COMPLETED calendar quarter; month = the last COMPLETED calendar month;
    90d = the 90 days ending on as_of."""
    if kind == "90d":
        return Period("90d", as_of - timedelta(days=89), as_of)
    if kind == "month":
        return _month(as_of.year, as_of.month - 1) if as_of.month > 1 else _month(as_of.year - 1, 12)
    if kind != "quarter":
        raise ValueError(f"unknown period {kind!r} (use quarter, month or 90d)")
    cur = (as_of.month - 1) // 3 + 1
    return _quarter(as_of.year, cur - 1) if cur > 1 else _quarter(as_of.year - 1, 4)


# ------------------------------------------------------------------ counts
def open_findings(findings: Iterable[dict]) -> list[dict]:
    return [f for f in findings if is_open(f)]


def counts_by_band(open_f: Iterable[dict]) -> dict[int, int]:
    out = {b: 0 for b in BANDS}
    for f in open_f:
        out[band(f)] += 1
    return out


def counts_by_severity(fs: Iterable[dict]) -> dict[str, int]:
    out = {s: 0 for s in SEVERITIES}
    for f in fs:
        out[severity(f)] += 1
    return out


def kev_open(open_f: Iterable[dict]) -> list[dict]:
    return [f for f in open_f if f.get("known_exploited")]


def breaches(open_f: Iterable[dict], as_of: date) -> list[dict]:
    return [f for f in open_f if sla_status(f, as_of)["status"] == "breached"]


def breaches_by_band(open_f: Iterable[dict], as_of: date) -> dict[int, int]:
    out = {b: 0 for b in BANDS}
    for f in breaches(open_f, as_of):
        out[band(f)] += 1
    return out


def sla_compliance(open_f: Iterable[dict], as_of: date) -> dict:
    """Share of open findings that HAVE an SLA and are still within it (100 % when none)."""
    with_sla = [f for f in open_f if SLA_DAYS[band(f)] is not None]
    bad = len(breaches(with_sla, as_of))
    total = len(with_sla)
    pct = 100.0 if total == 0 else round(100.0 * (total - bad) / total, 1)
    return {"total": total, "breached": bad, "within": total - bad, "pct": pct}


def ageing(open_f: Iterable[dict], as_of: date) -> dict[int, int]:
    """Open findings older than 30 / 60 / 90 days (cumulative)."""
    ages = [age_days(f, as_of) for f in open_f]
    return {n: sum(1 for a in ages if a > n) for n in AGEING_DAYS}


# ------------------------------------------------------------ period flows
def opened_in_period(findings: Iterable[dict], p: Period) -> list[dict]:
    return [f for f in findings if not excluded(f)
            and (d := discovered(f)) is not None and p.start <= d <= p.end]


def closed_in_period(findings: Iterable[dict], p: Period) -> list[dict]:
    return [f for f in findings if not excluded(f)
            and (m := mitigated_date(f)) is not None and p.start <= m <= p.end]


def mttr_by_band(closed: Iterable[dict]) -> dict:
    """Mean days to fix per band, plus overall. None where nothing was closed."""
    days: dict[int, list[int]] = {b: [] for b in BANDS}
    for f in closed:
        d, m = discovered(f), mitigated_date(f)
        if d and m:
            days[band(f)].append(max(0, (m - d).days))
    by_band = {b: (round(sum(v) / len(v), 1) if v else None) for b, v in days.items()}
    allv = [x for v in days.values() for x in v]
    return {"by_band": by_band, "count": {b: len(v) for b, v in days.items()},
            "overall": round(sum(allv) / len(allv), 1) if allv else None}


def closed_within_sla(closed: Iterable[dict]) -> dict:
    ok = total = 0
    for f in closed:
        sla = SLA_DAYS[band(f)]
        d, m = discovered(f), mitigated_date(f)
        if sla is None or not d or not m:
            continue
        total += 1
        ok += 1 if (m - d).days <= sla else 0
    return {"total": total, "within": ok,
            "pct": None if total == 0 else round(100.0 * ok / total, 1)}


FLOW_MONTHS_FOR_MONTHLY = 6


def flow_window(p: Period) -> Period:
    """Window of the opened/closed chart. A single month would be a lone pair of bars, so a
    monthly report shows the 6 months ending with its month; other periods show themselves."""
    if p.kind != "month":
        return p
    idx = p.year * 12 + (p.month - 1) - (FLOW_MONTHS_FOR_MONTHLY - 1)
    y, m = divmod(idx, 12)
    return Period("window", date(y, m + 1, 1), p.end)


def month_flow(findings: list[dict], p: Period) -> list[dict]:
    """Opened vs closed per calendar month, restricted to the period."""
    opened, closed = opened_in_period(findings, p), closed_in_period(findings, p)
    rows, y, m = [], p.start.year, p.start.month
    while (y, m) <= (p.end.year, p.end.month):
        o = sum(1 for f in opened if (discovered(f).year, discovered(f).month) == (y, m))
        c = sum(1 for f in closed if (mitigated_date(f).year, mitigated_date(f).month) == (y, m))
        rows.append({"year": y, "month": m, "opened": o, "closed": c})
        y, m = (y + 1, 1) if m == 12 else (y, m + 1)
    return rows


# ------------------------------------------------------- approximate trends
def open_at(findings: Iterable[dict], d: date) -> list[dict]:
    """Findings that were open on day d, reconstructed from dates (approximate)."""
    out = []
    for f in findings:
        if excluded(f):
            continue
        disc = discovered(f)
        if disc is None or disc > d:
            continue
        mit = mitigated_date(f)
        if mit is not None:
            if mit > d:
                out.append(f)
        elif f.get("active") and not f.get("is_mitigated"):
            out.append(f)
    return out


def month_ends(as_of: date, months: int = 6) -> list[date]:
    """Last day of each of the last `months` months; the final point is as_of itself."""
    out = []
    for i in range(months - 1, -1, -1):
        idx = as_of.year * 12 + (as_of.month - 1) - i
        y, m = divmod(idx, 12)
        last = date(y, m + 1, calendar.monthrange(y, m + 1)[1])
        out.append(min(last, as_of))
    return out


def trend_by_severity(findings: list[dict], as_of: date, months: int = 6) -> list[dict]:
    rows = []
    for d in month_ends(as_of, months):
        c = counts_by_severity(open_at(findings, d))
        rows.append({"date": d, "year": d.year, "month": d.month, **c, "total": sum(c.values())})
    return rows


def crit_high(counts: dict[str, int]) -> int:
    return counts.get("critical", 0) + counts.get("high", 0)


# ---------------------------------------------------------- assets and risks
def assets_at_risk(open_f: list[dict], assets_info: dict[str, dict],
                   last_scan: dict[str, Optional[date]], as_of: date) -> list[dict]:
    """One row per managed asset, riskiest first:
    KEV count, then open P1, SLA breaches, open P2, criticality weight, name."""
    by_asset: dict[str, list[dict]] = {name: [] for name in assets_info}
    for f in open_f:
        if f.get("asset") in by_asset:
            by_asset[f["asset"]].append(f)
    rows = []
    for name, fs in by_asset.items():
        info = assets_info[name]
        bands = counts_by_band(fs)
        rows.append({
            "asset": name, "criticality": info.get("criticality"),
            "weight": int(info.get("weight") or 1), "kind": info.get("kind"),
            "open": len(fs), "p1": bands[1], "p2": bands[2], "kev": len(kev_open(fs)),
            "breaches": len(breaches(fs, as_of)), "last_scan": last_scan.get(name)})
    rows.sort(key=lambda r: (-r["kev"], -r["p1"], -r["breaches"], -r["p2"], -r["weight"],
                             r["asset"]))
    return rows


def top_risks(open_f: list[dict], as_of: date, n: int = TOP_RISKS) -> list[dict]:
    """Highest-priority open findings: band, KEV first, severity, then oldest."""
    ranked = sorted(open_f, key=lambda f: (band(f), not f.get("known_exploited"),
                                           _SEV_RANK[severity(f)], -age_days(f, as_of),
                                           str(f.get("title") or "")))
    rows = []
    for f in ranked[:n]:
        s = sla_status(f, as_of)
        title = " ".join(str(f.get("title") or "").split())
        rows.append({"title": title if len(title) <= 110 else title[:107] + "...",
                     "asset": f.get("asset"), "band": band(f), "severity": severity(f),
                     "kev": bool(f.get("known_exploited")), "age": s["age"],
                     "sla_status": s["status"], "days_left": s["days_left"]})
    return rows


# ------------------------------------------------------------------ coverage
def coverage(jobs: list[dict], now: datetime) -> dict:
    """jobs: {asset, tool, target, every_days, last_success: datetime|None}."""
    rows, ok = [], 0
    for j in jobs:
        last = j.get("last_success")
        if last is None:
            state = "never"
        else:
            if last.tzinfo is None and now.tzinfo is not None:
                last = last.replace(tzinfo=now.tzinfo)
            state = "ok" if (now - last) <= timedelta(days=COVERAGE_FACTOR * float(j["every_days"])) \
                else "stale"
        ok += state == "ok"
        rows.append({**j, "last_success": last, "state": state})
    total = len(rows)
    sbom = [r for r in rows if r["tool"] == "trivy"]
    return {"total": total, "ok": ok, "rows": rows,
            "pct": None if total == 0 else round(100.0 * ok / total, 1),
            "sbom": {"total": len(sbom), "ok": sum(1 for r in sbom if r["state"] == "ok")}}


# --------------------------------------------------------------- status rule
def overall_status(open_f: list[dict], as_of: date, coverage_pct: Optional[float]) -> dict:
    kev = len(kev_open(open_f))
    bb = breaches_by_band(open_f, as_of)
    red = [r for r in ({"code": "kev_open", "n": kev}, {"code": "p1_breach", "n": bb[1]}) if r["n"]]
    if red:
        return {"status": "RED", "reasons": red}
    amber = []
    if bb[2]:
        amber.append({"code": "p2_breach", "n": bb[2]})
    if coverage_pct is not None and coverage_pct < COVERAGE_AMBER_BELOW:
        amber.append({"code": "coverage_low", "n": coverage_pct})
    return {"status": "AMBER" if amber else "GREEN", "reasons": amber}


# -------------------------------------------------------------- full context
def build_report(*, findings: list[dict], assets_info: dict[str, dict], jobs: list[dict],
                 last_scan: dict[str, Optional[date]], failed_runs: list[dict],
                 as_of: date, now: datetime, period: Period,
                 dt: Optional[dict] = None, wazuh: Optional[dict] = None,
                 freshness: Optional[dict] = None) -> dict:
    """Everything the template needs, as plain data. Wording is added by the renderer."""
    prev = period.previous()
    op = open_findings(findings)
    bands = counts_by_band(op)
    cov = coverage(jobs, now)
    status = overall_status(op, as_of, cov["pct"])
    opened, closed = opened_in_period(findings, period), closed_in_period(findings, period)
    sla = sla_compliance(op, as_of)
    end_now = counts_by_severity(open_at(findings, period.end))
    end_prev = counts_by_severity(open_at(findings, prev.end))
    kevs = kev_open(op)
    headline = {"open": len(op), "open_p1p2": bands[1] + bands[2], "kev": len(kevs),
                "sla_pct": sla["pct"], "coverage_pct": cov["pct"]}
    return {
        "as_of": as_of, "generated": now, "period": period, "previous": prev,
        "status": status, "headline": headline,
        "bands": bands, "severity_now": counts_by_severity(op),
        "kev_open": len(kevs), "kev_list": top_risks(kevs, as_of, 5),
        "approx": {"end_now": end_now, "end_prev": end_prev,
                   "crit_high_now": crit_high(end_now), "crit_high_prev": crit_high(end_prev),
                   "delta": crit_high(end_now) - crit_high(end_prev),
                   "total_now": sum(end_now.values()), "total_prev": sum(end_prev.values())},
        "trend": trend_by_severity(findings, as_of),
        "sla": sla, "breaches": breaches_by_band(op, as_of),
        "breaches_total": sla["breached"], "ageing": ageing(op, as_of),
        "opened": len(opened), "closed": len(closed), "flow": month_flow(findings, flow_window(period)),
        "mttr": mttr_by_band(closed), "closed_sla": closed_within_sla(closed),
        "assets": assets_at_risk(op, assets_info, last_scan, as_of),
        "top": top_risks(op, as_of), "coverage": cov, "failed_runs": failed_runs,
        "dt": dt, "wazuh": wazuh, "freshness": freshness or {},
    }

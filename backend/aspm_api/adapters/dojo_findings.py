"""DefectDojo -> Finding (contract 5.2, contracts/mapping-rules.md). Implements `FindingsService`.

Reused from the orchestrator, not rewritten: aspm.enrich.finding_cves, aspm.scoring.{normalize_severity,
original_severity, tag_rank, SEVERITY_RANK}, aspm.dojo.DojoClient (through ReadDojoClient).

Query translation (every item marked [VERIFY] is a DefectDojo filter name taken from its API documentation and
proven only against recorded fixtures, not against a live instance):
  asset -> test__engagement__product [VERIFY]      origin/environment -> test__engagement (comma list) [VERIFY]
  priority -> tags=prio:pN                         severity -> severity=<Title case>
  status -> the flags duplicate, false_p, out_of_scope, risk_accepted, is_mitigated (first match wins)
  cve -> vulnerability_id [VERIFY]                 kev -> known_exploited
  q -> title [VERIFY]                              sort severity|epss_score|first_seen -> o=... [VERIFY]
  sort priority -> six cheap count calls, then the page is assembled from the prio:p1..p5 buckets and an
  unprioritised bucket (not_tags [VERIFY]); the counts are cross-checked against the unfiltered total.
Defence in depth: every returned finding is checked against the requested filters. If DefectDojo ignored a filter
the call fails as UPSTREAM_UNAVAILABLE/malformed instead of returning wrong data.
"""
from __future__ import annotations

import logging
import re
import threading
import time
from datetime import date, datetime, timezone
from typing import Any, Callable, Optional

from aspm.enrich import finding_cves
from aspm.scoring import SEVERITY_RANK, normalize_severity, original_severity, tag_rank
from pydantic import ValidationError

from .dojo_index import DojoIndex, Resolved, split_engagement
from .interfaces import (FINDING_SORT_FIELDS, ErrorDetail, Finding, FindingFilters, FindingsSummary, NotFound, Page,
                         UpstreamUnavailable, ValidationFailed, parse_sort)

log = logging.getLogger("aspm_api.adapters.dojo")

_ID = re.compile(r"^dojo-([0-9]+)$")
SEVERITY_TITLE = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}
PRIORITY_BUCKETS: list[Optional[str]] = ["p1", "p2", "p3", "p4", "p5", None]
SUMMARY_PAGE = 500
_FLAGS = ("duplicate", "false_p", "out_of_scope", "risk_accepted", "is_mitigated")
# status -> the flags that must be true / false so that "first match wins" holds on the server side
_STATUS_FLAGS: dict[str, dict[str, bool]] = {
    "duplicate": {"duplicate": True},
    "false_positive": {"false_p": True, "duplicate": False},
    "out_of_scope": {"out_of_scope": True, "duplicate": False, "false_p": False},
    "risk_accepted": {"risk_accepted": True, "duplicate": False, "false_p": False, "out_of_scope": False},
    "mitigated": {"is_mitigated": True, "duplicate": False, "false_p": False, "out_of_scope": False,
                  "risk_accepted": False},
    "active": {f: False for f in _FLAGS},
}


def _malformed() -> UpstreamUnavailable:
    return UpstreamUnavailable("defectdojo", "malformed")


# ------------------------------------------------------------------------------------------------ mapping
def finding_status(raw: dict) -> str:
    """Precedence, first match wins (CHANGELOG 1.2.1): duplicate, false_positive, out_of_scope, risk_accepted,
    mitigated, active."""
    if raw.get("duplicate"):
        return "duplicate"
    if raw.get("false_p"):
        return "false_positive"
    if raw.get("out_of_scope"):
        return "out_of_scope"
    if raw.get("risk_accepted"):
        return "risk_accepted"
    if raw.get("is_mitigated"):
        return "mitigated"
    return "active"


def _dt(value: Any) -> Optional[datetime]:
    if not value:
        return None
    try:
        d = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return d.replace(tzinfo=timezone.utc) if d.tzinfo is None else d.astimezone(timezone.utc)


def _date(value: Any) -> Optional[date]:
    try:
        return date.fromisoformat(str(value)[:10]) if value else None
    except ValueError:
        return None


def _num(value: Any) -> Optional[float]:
    try:
        return None if value is None else float(value)
    except (TypeError, ValueError):
        return None


def _component(raw: dict) -> Optional[str]:
    name = (raw.get("component_name") or "").strip()
    if not name:
        return None
    return f"{name} {raw.get('component_version') or ''}".strip()


def map_finding(raw: dict, resolved: Optional[Resolved], *, public_url: Optional[str], now: datetime) -> Finding:
    """One Dojo finding payload -> Finding. Never copies `url`, `next` or any other link from the payload."""
    fid = int(raw["id"])
    tags = [str(t) for t in (raw.get("tags") or [])]
    rank = tag_rank(tags)
    severity = normalize_severity(raw.get("severity"))
    if resolved is None:
        log.warning("finding %s: its test is not in the engagement index", fid)
        asset = {"id": "unknown", "name": "unknown"}
        engagement = {"id": "unknown", "name": "unknown"}
        origin, env = "unknown", None
    else:
        asset = {"id": resolved.product_name, "name": resolved.product_name}
        engagement = {"id": str(resolved.engagement_id), "name": resolved.engagement_name}
        origin, env = split_engagement(resolved.engagement_name)
    try:
        return Finding(
            id=f"dojo-{fid}", external_id=str(fid), source="defectdojo", origin=origin,
            title=str(raw.get("title") or ""), description=raw.get("description") or None,
            severity=severity, original_severity=original_severity(raw.get("severity"), tags),
            priority=f"p{rank}" if rank else None, status=finding_status(raw), asset=asset, environment=env,
            engagement=engagement, test_id=None if raw.get("test") is None else str(raw["test"]),
            component=_component(raw), cve=finding_cves(raw), epss_score=_num(raw.get("epss_score")),
            epss_percentile=_num(raw.get("epss_percentile")), known_exploited=bool(raw.get("known_exploited")),
            kev_date=_date(raw.get("kev_date")), first_seen=_dt(raw.get("created")),
            last_seen=_dt(raw.get("last_reviewed")) or _dt(raw.get("updated")),
            remediation=raw.get("mitigation") or None,
            source_url=f"{public_url}/finding/{fid}" if public_url else None, retrieved_at=now)
    except (ValidationError, KeyError, TypeError, ValueError):
        log.warning("finding %s could not be mapped", fid)
        raise _malformed() from None


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


# ------------------------------------------------------------------------------------------------ service
class DojoFindingsService:
    """Read-only. Raises UpstreamUnavailable("defectdojo", ...), NotFound, ValidationFailed."""

    def __init__(self, client: Any, index: DojoIndex, *, public_url: Optional[str] = None,
                 clock: Callable[[], datetime] = _utcnow, summary_ttl: float = 300.0,
                 mono: Callable[[], float] = time.monotonic):
        self._c, self._index, self._public_url = client, index, public_url
        self._clock, self._summary_ttl, self._mono = clock, summary_ttl, mono
        self._summary: Optional[tuple[float, FindingsSummary]] = None
        self._lock = threading.Lock()

    # ---------------------------------------------------------------- get
    def get(self, finding_id: str) -> Finding:
        m = _ID.match(finding_id or "")
        if not m:
            raise NotFound("finding")
        try:
            raw = self._c.get(f"/api/v2/findings/{int(m.group(1))}/")
        except NotFound:
            raise NotFound("finding") from None
        if "id" not in raw:
            raise _malformed()
        return map_finding(raw, self._index.resolve(raw.get("test")), public_url=self._public_url, now=self._clock())

    # ---------------------------------------------------------------- list
    def list(self, filters: FindingFilters, *, page: int = 1, page_size: int = 25,
             sort: Optional[str] = None) -> Page[Finding]:
        if page < 1 or not 1 <= page_size <= 200:
            raise ValidationFailed([ErrorDetail("page", "page >= 1 and 1 <= page_size <= 200")])
        srt = parse_sort(sort, FINDING_SORT_FIELDS)
        plan = self._plan(filters)
        if plan is None:                                   # the asset, origin or environment matches nothing
            return Page[Finding](items=[], page=page, page_size=page_size, total=0)
        if srt and srt[0] == "priority" and filters.priority is None:
            raws, total = self._priority_window(plan, srt[1], page, page_size)
        else:
            data = self._c.get("/api/v2/findings/", **plan, limit=page_size, offset=(page - 1) * page_size,
                               o=self._order(srt))
            raws, total = self._results(data)
        resolved = self._index.resolve_many(r.get("test") for r in raws)
        now = self._clock()
        items = [map_finding(r, resolved.get(int(r["test"])) if r.get("test") is not None else None,
                             public_url=self._public_url, now=now) for r in raws]
        for f in items:
            self._guard(f, filters)
        return Page[Finding](items=items, page=page, page_size=page_size, total=total)

    @staticmethod
    def _results(data: dict) -> tuple[list[dict], int]:
        res, count = data.get("results"), data.get("count")
        if not isinstance(res, list) or not isinstance(count, int):
            raise _malformed()
        return res, count

    @staticmethod
    def _order(srt: Optional[tuple[str, bool]]) -> str:
        if srt is None:
            return "-created"
        field, desc = srt
        col = {"severity": "numerical_severity", "epss_score": "epss_score", "first_seen": "created",
               "priority": "numerical_severity"}[field]
        return f"-{col}" if desc else col

    def _plan(self, f: FindingFilters) -> Optional[dict[str, Any]]:
        """Dojo query parameters for the filters, or None when the filters can match nothing."""
        p: dict[str, Any] = {}
        pid = None
        if f.asset:
            pid = self._index.product_id(f.asset)
            if pid is None:
                return None
            p["test__engagement__product"] = pid
        if f.origin or f.environment:
            ids = self._index.engagements(origin=f.origin, environment=f.environment, product_id=pid)
            if not ids:
                return None
            p["test__engagement"] = ",".join(str(i) for i in ids)
        if f.priority:
            p["tags"] = f"prio:{f.priority}"
        if f.severity:
            p["severity"] = SEVERITY_TITLE[f.severity]
        if f.status:
            p.update({k: str(v).lower() for k, v in _STATUS_FLAGS[f.status].items()})
        if f.cve:
            p["vulnerability_id"] = f.cve.strip().upper()
        if f.kev is not None:
            p["known_exploited"] = str(f.kev).lower()
        if f.q:
            p["title"] = f.q
        return p

    def _guard(self, f: Finding, flt: FindingFilters) -> None:
        """Defence in depth: DefectDojo silently ignores filters it does not know."""
        ok = ((not flt.asset or f.asset.name == flt.asset) and (not flt.priority or f.priority == flt.priority)
              and (not flt.severity or f.severity == flt.severity) and (not flt.status or f.status == flt.status)
              and (not flt.origin or f.origin == flt.origin)
              and (not flt.environment or f.environment == flt.environment)
              and (not flt.cve or flt.cve.strip().upper() in f.cve) and (flt.kev is None or f.known_exploited == flt.kev)
              and (not flt.q or flt.q.lower() in f.title.lower()))
        if not ok:
            log.warning("DefectDojo returned finding %s that does not match the requested filters", f.external_id)
            raise _malformed()

    # ---------------------------------------------------------------- priority sort
    @staticmethod
    def _bucket(plan: dict[str, Any], b: Optional[str]) -> dict[str, Any]:
        q = dict(plan)
        if b:
            q["tags"] = f"prio:{b}"
        else:
            q["not_tags"] = ",".join(f"prio:p{i}" for i in range(1, 6))
        return q

    def _count(self, params: dict[str, Any]) -> int:
        n = self._c.get("/api/v2/findings/", **params, limit=1).get("count")
        if not isinstance(n, int):
            raise _malformed()
        return n

    def _priority_window(self, plan: dict[str, Any], desc: bool, page: int, page_size: int) -> tuple[list[dict], int]:
        order = PRIORITY_BUCKETS[::-1] if desc else PRIORITY_BUCKETS
        counts = [self._count(self._bucket(plan, b)) for b in order]
        total = sum(counts)
        if total != self._count(plan):                     # not_tags ignored, or a finding with two prio tags
            log.warning("priority buckets do not add up to the unfiltered total")
            raise _malformed()
        start, end, cursor, out = (page - 1) * page_size, page * page_size, 0, []
        for b, c in zip(order, counts):
            lo, hi = max(start, cursor), min(end, cursor + c)
            if lo < hi:
                res, _ = self._results(self._c.get("/api/v2/findings/", **self._bucket(plan, b), limit=hi - lo,
                                                   offset=lo - cursor, o="numerical_severity"))
                if b is None and any(tag_rank(r.get("tags")) for r in res):
                    raise _malformed()
                out.extend(res)
            cursor += c
            if cursor >= end:
                break
        return out, total

    # ---------------------------------------------------------------- summary
    def summary(self) -> FindingsSummary:
        """Open findings (status active), CVE findings counted once per asset and CVE set (`unique_cve_per_asset`).
        A group takes its best priority, its highest severity and is known_exploited if any member is. [PROPOSED]
        Cached for `summary_ttl` seconds; the scan walks every open finding in pages of 500."""
        with self._lock:
            if self._summary and self._mono() - self._summary[0] <= self._summary_ttl:
                return self._summary[1]
            result = self._compute_summary()
            self._summary = (self._mono(), result)
            return result

    def _compute_summary(self) -> FindingsSummary:
        params = {k: str(v).lower() for k, v in _STATUS_FLAGS["active"].items()}
        groups: dict[Any, list] = {}                       # key -> [best rank|None, best severity rank, kev]
        offset = 0
        while True:
            res, count = self._results(self._c.get("/api/v2/findings/", **params, limit=SUMMARY_PAGE, offset=offset,
                                                   o="id"))
            resolved = self._index.resolve_many(r.get("test") for r in res)
            for r in res:
                if finding_status(r) != "active":
                    continue
                res_ = resolved.get(int(r["test"])) if r.get("test") is not None else None
                asset = res_.product_name if res_ else "unknown"
                cves = finding_cves(r)
                key = (asset, tuple(cves)) if cves else ("finding", r.get("id"))
                rank = tag_rank(r.get("tags"))
                sev = SEVERITY_RANK[normalize_severity(r.get("severity"))]
                g = groups.setdefault(key, [None, sev, False])
                g[0] = rank if g[0] is None else (g[0] if rank is None else min(g[0], rank))
                g[1] = min(g[1], sev)
                g[2] = g[2] or bool(r.get("known_exploited"))
            offset += SUMMARY_PAGE
            if not res or offset >= count:
                break
        by_p = {f"p{i}": 0 for i in range(1, 6)} | {"unprioritized": 0}
        by_s = {n: 0 for n in ("critical", "high", "medium", "low", "info")}
        names = {v: k for k, v in SEVERITY_RANK.items()}
        for rank, sev, kev in groups.values():
            by_p["unprioritized" if rank is None else f"p{rank}"] += 1
            by_s[names[sev]] += 1
        return FindingsSummary(open_total=len(groups), by_priority=by_p, by_severity=by_s,
                               known_exploited=sum(1 for g in groups.values() if g[2]),
                               aggregation="unique_cve_per_asset")

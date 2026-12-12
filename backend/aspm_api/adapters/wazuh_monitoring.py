"""Wazuh -> MonitoringSummary / MonitoringAgent / MonitoringVulnerability. Implements `MonitoringService`.

Mapping: contracts/mapping-rules.md ("Wazuh indexer -> Monitoring"). Reused from the orchestrator: pull.get_path,
pull.DEFAULT_INDEX, pull.tls_setting (through config).

* Vulnerabilities come from the INDEXER (`wazuh-states-vulnerabilities-*`). Sorted newest detection first, then agent id
  and CVE, so paging is stable. DefectDojo holds fewer documents than the indexer; that is expected.
* Agents come from the MANAGER API, which is optional (WAZUH_API_URL/USER/PASS): the indexer only knows agent id and
  name, not the status. Without it `agents()` answers UPSTREAM_UNAVAILABLE (not_configured) and the summary has
  `agents: null`. The manager itself (agent 000) is not listed or counted.
* Summary sections are independent: a section whose source is not configured or down is `null`, never zeros; if every
  source that was tried failed, the first error is raised.

[VERIFY] against the live instance (the self-check tests them): severity values are keywords (`Critical`, `High`...);
agent.id / agent.name are keywords; sorting on vulnerability.detected_at, agent.id, vulnerability.id; the manager API
parameters `q=id!=000`, `status`, `sort=+name`, `select`, and the answer field names (lastKeepAlive, os.name, os.version).
"""
from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timezone
from typing import Any, Callable, Optional

from aspm.pull import DEFAULT_INDEX, get_path
from pydantic import ValidationError

from .wazuh_client import MissingWazuhClient
from .interfaces import (ErrorDetail, MonitoringAgent, MonitoringSummary, MonitoringVulnerability, Page, Severity,
                         UpstreamUnavailable, ValidationFailed)

log = logging.getLogger("aspm_api.adapters.wazuh")
SRC = "wazuh"
MAX_WINDOW = 10_000                      # OpenSearch's default index.max_result_window
KNOWN = ("critical", "high", "medium", "low")
VARIANTS = {s: [s, s.capitalize(), s.upper()] for s in KNOWN}
ALL_VARIANTS = [v for vs in VARIANTS.values() for v in vs]
SORT = [{"vulnerability.detected_at": {"order": "desc", "unmapped_type": "date"}},
        {"agent.id": {"order": "asc", "unmapped_type": "keyword"}},
        {"vulnerability.id": {"order": "asc", "unmapped_type": "keyword"}}]
MANAGER_ID = "000"


def _malformed() -> UpstreamUnavailable:
    return UpstreamUnavailable(SRC, "malformed")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _dt(value: Any) -> Optional[datetime]:
    """ISO date-time text -> aware UTC datetime. Placeholders (year 1970 or 9999) and garbage -> None."""
    if not value or not isinstance(value, str):
        return None
    try:
        d = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    d = d.replace(tzinfo=timezone.utc) if d.tzinfo is None else d.astimezone(timezone.utc)
    return None if d.year <= 1970 or d.year >= 9999 else d


def severity_of(value: Any) -> str:
    """critical|high|medium|low, anything else (Untriaged, missing) -> info."""
    v = str(value or "").strip().lower()
    return v if v in KNOWN else "info"


def map_vulnerability(doc: dict) -> MonitoringVulnerability:
    name, version = get_path(doc, "package.name"), get_path(doc, "package.version")
    package = " ".join(str(x) for x in (name, version) if x) or None
    try:
        return MonitoringVulnerability(
            agent_id=str(get_path(doc, "agent.id") or "unknown"), agent_name=str(get_path(doc, "agent.name") or "unknown"),
            cve=str(get_path(doc, "vulnerability.id") or "unknown").strip(),
            severity=severity_of(get_path(doc, "vulnerability.severity")), package=package,
            detected_at=_dt(get_path(doc, "vulnerability.detected_at")), category="vulnerability")
    except (ValidationError, TypeError):
        raise _malformed() from None


def map_agent(a: dict) -> MonitoringAgent:
    try:
        os_ = a.get("os") if isinstance(a.get("os"), dict) else {}
        os_text = " ".join(str(x) for x in (os_.get("name"), os_.get("version")) if x) or None
        return MonitoringAgent(id=str(a["id"]), name=str(a["name"]), status=str(a.get("status") or "unknown"),
                               ip=a.get("ip") if isinstance(a.get("ip"), str) and a.get("ip") else None, os=os_text,
                               last_keepalive=_dt(a.get("lastKeepAlive")), category="agent")
    except (KeyError, ValidationError, TypeError):
        raise _malformed() from None


def severity_clause(severity: str) -> dict:
    """Query part for one contract severity. `info` is everything that is not one of the four known values."""
    if severity == "info":
        return {"must_not": [{"terms": {"vulnerability.severity": ALL_VARIANTS}}]}
    return {"filter": [{"terms": {"vulnerability.severity": VARIANTS[severity]}}]}


class WazuhMonitoringService:
    """Read-only. Raises UpstreamUnavailable("wazuh", ...), ValidationFailed."""

    def __init__(self, indexer: Any, manager: Any, *, index: str = DEFAULT_INDEX, clock: Callable[[], datetime] = _utcnow,
                 summary_ttl: float = 30.0, mono: Callable[[], float] = time.monotonic):
        self._ix, self._mgr, self._index = indexer, manager, index
        self._clock, self._ttl, self._mono = clock, summary_ttl, mono
        self._summary: Optional[tuple[float, MonitoringSummary]] = None
        self._lock = threading.Lock()

    @staticmethod
    def _paging(page: int, page_size: int) -> int:
        if page < 1 or not 1 <= page_size <= 200:
            raise ValidationFailed([ErrorDetail("page", "page >= 1 and 1 <= page_size <= 200")])
        return (page - 1) * page_size

    # ------------------------------------------------------------------ vulnerabilities (indexer)
    def vulnerabilities(self, *, severity: Optional[Severity] = None, agent: Optional[str] = None, page: int = 1,
                        page_size: int = 25) -> Page[MonitoringVulnerability]:
        offset = self._paging(page, page_size)
        if severity is not None and severity not in ("critical", "high", "medium", "low", "info"):
            raise ValidationFailed([ErrorDetail("severity", "must be one of: critical, high, medium, low, info")])
        if offset + page_size > MAX_WINDOW:
            raise ValidationFailed([ErrorDetail("page", f"only the first {MAX_WINDOW} results can be paged; "
                                                        "narrow the list with severity or agent")])
        bool_q: dict[str, list] = {"filter": [], "must_not": []}
        if severity:
            for k, v in severity_clause(severity).items():
                bool_q[k] += v
        if agent:
            bool_q["filter"].append({"bool": {"should": [{"term": {"agent.id": agent}}, {"term": {"agent.name": agent}}],
                                              "minimum_should_match": 1}})
        query = {"bool": {k: v for k, v in bool_q.items() if v}} if any(bool_q.values()) else {"match_all": {}}
        data = self._ix.search(self._index, {"from": offset, "size": page_size, "track_total_hits": True,
                                             "sort": SORT, "query": query})
        hits = data.get("hits")
        total = (hits.get("total") or {}).get("value") if isinstance(hits, dict) else None
        rows = hits.get("hits") if isinstance(hits, dict) else None
        if not isinstance(total, int) or not isinstance(rows, list):
            raise _malformed()
        items = [map_vulnerability(h.get("_source") or {}) for h in rows]
        for v in items:                                              # defence in depth: the filters must have worked
            if (severity and v.severity != severity) or (agent and agent not in (v.agent_id, v.agent_name)):
                log.warning("the Wazuh indexer returned a document that does not match the requested filters")
                raise _malformed()
        return Page[MonitoringVulnerability](items=items, page=page, page_size=page_size, total=total)

    # ------------------------------------------------------------------ agents (manager API)
    def _agents_call(self, **params: Any) -> dict:
        data = self._mgr.get("/agents", q="id!=" + MANAGER_ID, **params)
        if not isinstance(data.get("affected_items"), list) or not isinstance(data.get("total_affected_items"), int):
            raise _malformed()
        return data

    def agents(self, *, page: int = 1, page_size: int = 25) -> Page[MonitoringAgent]:
        offset = self._paging(page, page_size)
        data = self._agents_call(limit=page_size, offset=offset, sort="+name",
                                 select="id,name,ip,status,os.name,os.version,lastKeepAlive")
        items = [map_agent(a) for a in data["affected_items"] if str(a.get("id")) != MANAGER_ID]
        return Page[MonitoringAgent](items=items, page=page, page_size=page_size, total=data["total_affected_items"])

    # ------------------------------------------------------------------ summary
    def summary(self) -> MonitoringSummary:
        with self._lock:
            if self._summary and self._mono() - self._summary[0] <= self._ttl:
                return self._summary[1]
            result = self._compute_summary()
            self._summary = (self._mono(), result)
            return result

    def _compute_summary(self) -> MonitoringSummary:
        errors: list[UpstreamUnavailable] = []
        vulns = agents = None
        try:
            data = self._ix.search(self._index, {"size": 0, "track_total_hits": True,
                                                 "aggs": {"sev": {"terms": {"field": "vulnerability.severity", "size": 50}}}})
            buckets = ((data.get("aggregations") or {}).get("sev") or {}).get("buckets")
            if not isinstance(buckets, list):
                raise _malformed()
            counts = {k: 0 for k in KNOWN}
            for b in buckets:
                k = str(b.get("key", "")).lower()
                if k in counts and isinstance(b.get("doc_count"), int):
                    counts[k] += b["doc_count"]
            vulns = counts
        except UpstreamUnavailable as e:
            errors.append(e)
        if not isinstance(self._mgr, MissingWazuhClient):
            try:
                total = self._agents_call(limit=1)["total_affected_items"]
                active = self._agents_call(limit=1, status="active")["total_affected_items"]
                disc = self._agents_call(limit=1, status="disconnected")["total_affected_items"]
                agents = {"total": total, "active": active, "disconnected": disc}
            except UpstreamUnavailable as e:
                errors.append(e)
        if errors and vulns is None and agents is None:
            raise errors[0]
        return MonitoringSummary(agents=agents, vulnerabilities=vulns)

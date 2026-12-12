"""Dependency-Track -> DependencyProject / DependencyComponent / DependencyVulnerability.

Implements `DependencyService` following contracts/mapping-rules.md ("Dependency-Track components and
vulnerabilities") and contract 5.3. A DT vulnerability is NEVER merged with a DefectDojo finding.

Facts the code relies on (from the owner's real samples):
  * send BOTH pageSize and pageNumber; the total is the response header X-Total-Count;
  * every project, component and vulnerability embeds the full project (about 120 KB each, `directDependencies` is a
    106 KB string): pages of 25, a short-TTL cache per project, the nested project is dropped at once, no raw payload
    is ever logged, cached or returned;
  * one DependencyVulnerability per (component, vulnerability) pair taken from `components[]`, de-duplicated on
    (vulnerability uuid, component uuid); `vulnId` is GHSA-/ECHO-, title can be null, severity is UPPER case.

[VERIFY] against the live instance (the self-check command tests them): `searchText`, `excludeInactive`, `orderBy`
and `sortOrder` on /project; `includeMetrics` on /component/project/{uuid}; `suppressed` on
/vulnerability/project/{uuid}; GET /finding/project/{uuid} for the analysis state (the vulnerability payload has none).
"""
from __future__ import annotations

import logging
import re
import threading
import time
from datetime import datetime, timezone
from typing import Any, Callable, Optional

from pydantic import ValidationError

from .cvss import cvss3_base_score
from .interfaces import (DependencyComponent, DependencyProject, DependencyVulnerability, DepSeverity, ErrorDetail,
                         NotFound, Page, UpstreamUnavailable, ValidationFailed)

log = logging.getLogger("aspm_api.adapters.dt")
SRC = "dependency_track"
DT_PAGE = 25
MAX_PAGES = 400                                   # safety stop: 10,000 objects
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unassigned": 5}


def _malformed() -> UpstreamUnavailable:
    return UpstreamUnavailable(SRC, "malformed")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _ms(value: Any) -> Optional[datetime]:
    """Epoch milliseconds -> aware UTC datetime; anything else -> None."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        return datetime.fromtimestamp(value / 1000.0, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def _int(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def _num(value: Any) -> Optional[float]:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _str(value: Any) -> Optional[str]:
    return value if isinstance(value, str) and value != "" else None


def asset_id_for(name: str, known_assets: set[str]) -> Optional[str]:
    """`<asset>/<repo or image path>` -> the asset when it is a known one (the image path has slashes of its own)."""
    head = (name or "").split("/", 1)[0]
    return head if head and "/" in name and head in known_assets else None


def severity_of(value: Any) -> str:
    v = str(value or "").strip().lower()
    return v if v in _SEV_RANK else "unassigned"


def cvss_of(v: dict) -> Optional[float]:
    """CVSS v3 base score if present, else v2, else (when only a v3 vector is sent) computed from the vector."""
    return _num(v.get("cvssV3BaseScore")) if _num(v.get("cvssV3BaseScore")) is not None else (
        _num(v.get("cvssV2BaseScore")) if _num(v.get("cvssV2BaseScore")) is not None
        else cvss3_base_score(_str(v.get("cvssV3Vector"))))


def map_project(raw: dict, *, known_assets: set[str], public_url: Optional[str], now: datetime) -> DependencyProject:
    """Only the fields the contract needs are read; `directDependencies` and everything else is ignored."""
    try:
        m = raw.get("metrics") if isinstance(raw.get("metrics"), dict) else {}
        name = str(raw["name"])
        uuid = str(raw["uuid"])
        return DependencyProject(
            uuid=uuid, name=name, version=_str(raw.get("version")), asset_id=asset_id_for(name, known_assets),
            last_bom_import=_ms(raw.get("lastBomImport")),
            metrics=dict(critical=_int(m.get("critical")), high=_int(m.get("high")), medium=_int(m.get("medium")),
                         low=_int(m.get("low")), unassigned=_int(m.get("unassigned")),
                         components=_int(m.get("components"))),
            source_url=f"{public_url}/projects/{uuid}" if public_url else None, retrieved_at=now)
    except (KeyError, TypeError, ValidationError):
        raise _malformed() from None


def map_component(raw: dict, *, now: datetime) -> DependencyComponent:
    try:
        m = raw.get("metrics") if isinstance(raw.get("metrics"), dict) else {}
        return DependencyComponent(uuid=str(raw["uuid"]), name=str(raw["name"]), version=_str(raw.get("version")),
                                   purl=_str(raw.get("purl")), vulnerability_count=_int(m.get("vulnerabilities")),
                                   retrieved_at=now)
    except (KeyError, TypeError, ValidationError):
        raise _malformed() from None


class DTrackDependencyService:
    """Read-only. Raises UpstreamUnavailable("dependency_track", ...), NotFound, ValidationFailed."""

    def __init__(self, client: Any, known_assets: Callable[[], set[str]], *, public_url: Optional[str] = None,
                 clock: Callable[[], datetime] = _utcnow, ttl: float = 60.0,
                 mono: Callable[[], float] = time.monotonic):
        self._c, self._known, self._public_url = client, known_assets, public_url
        self._clock, self._ttl, self._mono = clock, ttl, mono
        self._cache: dict[tuple, tuple[float, list]] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ transport helpers
    def _list(self, path: str, page_number: int, page_size: int, **params: Any) -> tuple[list, int]:
        body, headers = self._c.read(path, pageSize=page_size, pageNumber=page_number, **params)
        if not isinstance(body, list):
            raise _malformed()
        raw_total = headers.get("X-Total-Count")
        try:
            total = int(raw_total)
        except (TypeError, ValueError):
            if len(body) < page_size and page_number == 1:
                total = len(body)
            else:
                raise _malformed() from None
        return body, total

    def _all(self, path: str, **params: Any) -> list:
        """Every object of a list endpoint, 25 per request (the total comes from X-Total-Count)."""
        out: list = []
        for n in range(1, MAX_PAGES + 1):
            items, total = self._list(path, n, DT_PAGE, **params)
            out.extend(items)
            if not items or len(out) >= total:
                return out
        raise _malformed()

    def _cached(self, key: tuple, build: Callable[[], list]) -> list:
        with self._lock:
            hit = self._cache.get(key)
            if hit and self._mono() - hit[0] <= self._ttl:
                return hit[1]
            value = build()
            self._cache[key] = (self._mono(), value)
            for k in [k for k, (t, _) in self._cache.items() if self._mono() - t > self._ttl]:
                del self._cache[k]
            return value

    @staticmethod
    def _check_paging(page: int, page_size: int) -> None:
        if page < 1 or not 1 <= page_size <= 200:
            raise ValidationFailed([ErrorDetail("page", "page >= 1 and 1 <= page_size <= 200")])

    @staticmethod
    def _check_uuid(uuid: str) -> str:
        if not isinstance(uuid, str) or not _UUID.match(uuid):
            raise NotFound("project")
        return uuid.lower()

    # ------------------------------------------------------------------ projects
    def projects(self, *, q: Optional[str] = None, asset: Optional[str] = None, page: int = 1,
                 page_size: int = 25) -> Page[DependencyProject]:
        self._check_paging(page, page_size)
        known, now = self._known(), self._clock()
        if asset:
            if asset not in known:
                return Page[DependencyProject](items=[], page=page, page_size=page_size, total=0)
            allp = self._cached(("asset", asset, q or ""), lambda: sorted(
                (p for p in (map_project(r, known_assets=known, public_url=self._public_url, now=now)
                             for r in self._all("/api/v1/project", excludeInactive="true", searchText=asset + "/"))
                 if p.asset_id == asset and (not q or q.lower() in p.name.lower())), key=lambda p: p.name))
            lo = (page - 1) * page_size
            return Page[DependencyProject](items=allp[lo: lo + page_size], page=page, page_size=page_size,
                                           total=len(allp))
        params: dict[str, Any] = {"excludeInactive": "true", "orderBy": "name", "sortOrder": "asc"}
        if q:
            params["searchText"] = q
        raws, total = self._list("/api/v1/project", page, page_size, **params)
        items = [map_project(r, known_assets=known, public_url=self._public_url, now=now) for r in raws]
        if q and any(q.lower() not in p.name.lower() for p in items):        # Dojo-style guard: filter was ignored
            log.warning("Dependency-Track ignored the project search")
            raise _malformed()
        return Page[DependencyProject](items=items, page=page, page_size=page_size, total=total)

    def project(self, uuid: str) -> DependencyProject:
        uuid = self._check_uuid(uuid)
        try:
            body, _ = self._c.read(f"/api/v1/project/{uuid}")
        except NotFound:
            raise NotFound("project") from None
        if not isinstance(body, dict):
            raise _malformed()
        return map_project(body, known_assets=self._known(), public_url=self._public_url, now=self._clock())

    # ------------------------------------------------------------------ components
    def components(self, uuid: str, *, page: int = 1, page_size: int = 25) -> Page[DependencyComponent]:
        self._check_paging(page, page_size)
        uuid = self._check_uuid(uuid)
        try:
            raws, total = self._list(f"/api/v1/component/project/{uuid}", page, page_size, includeMetrics="true")
        except NotFound:
            raise NotFound("project") from None
        now = self._clock()
        items = [map_component(r, now=now) for r in raws]          # the nested project is never read or kept
        return Page[DependencyComponent](items=items, page=page, page_size=page_size, total=total)

    # ------------------------------------------------------------------ vulnerabilities
    def vulnerabilities(self, uuid: str, *, severity: Optional[DepSeverity] = None, page: int = 1,
                        page_size: int = 25) -> Page[DependencyVulnerability]:
        self._check_paging(page, page_size)
        uuid = self._check_uuid(uuid)
        if severity is not None and severity not in _SEV_RANK:
            raise ValidationFailed([ErrorDetail("severity", f"must be one of: {', '.join(_SEV_RANK)}")])
        pairs = self._cached(("vulns", uuid), lambda: self._build_pairs(uuid))
        if severity:
            pairs = [p for p in pairs if p.vulnerability.severity == severity]
        lo = (page - 1) * page_size
        return Page[DependencyVulnerability](items=pairs[lo: lo + page_size], page=page, page_size=page_size,
                                             total=len(pairs))

    def _analysis_states(self, uuid: str) -> dict[tuple[str, str], str]:
        """(component uuid, vulnerability uuid) -> analysis state in lower case, from GET /finding/project/{uuid}.
        The vulnerability payload does not carry it. A pair without a finding is `not_set`."""
        body, _ = self._c.read(f"/api/v1/finding/project/{uuid}", suppressed="false")
        if not isinstance(body, list):
            raise _malformed()
        out: dict[tuple[str, str], str] = {}
        for f in body:
            try:
                state = (f.get("analysis") or {}).get("state")
                out[(str(f["component"]["uuid"]), str(f["vulnerability"]["uuid"]))] = (
                    str(state).lower() if state else "not_set")
            except (KeyError, TypeError, AttributeError):
                continue
        return out

    def _build_pairs(self, uuid: str) -> list[DependencyVulnerability]:
        proj = self.project(uuid)                                   # NotFound for an unknown project, before the heavy calls
        raws = self._all(f"/api/v1/vulnerability/project/{uuid}", suppressed="false")
        states = self._analysis_states(uuid)
        now, seen, out = self._clock(), set(), []
        for v in raws:
            try:
                vuln_uuid, vuln_id = str(v["uuid"]), str(v["vulnId"])
                comps = v.get("components") or []
                if not isinstance(comps, list):
                    raise TypeError
            except (KeyError, TypeError):
                raise _malformed() from None
            for c in comps:
                try:
                    nested = c.get("project")
                    if isinstance(nested, dict) and str(nested.get("uuid", uuid)).lower() != uuid:
                        continue                                   # a component of another project
                    comp_uuid = str(c["uuid"])
                    key = (vuln_uuid, comp_uuid)
                    if key in seen:
                        continue                                    # the same pair appears twice in a page
                    seen.add(key)
                    out.append(DependencyVulnerability(
                        id=f"dt-{uuid}-{comp_uuid}-{vuln_id}", source="dependency_track",
                        project=dict(uuid=proj.uuid, name=proj.name, version=proj.version, asset_id=proj.asset_id),
                        component=dict(uuid=comp_uuid, name=str(c["name"]), version=_str(c.get("version")),
                                       purl=_str(c.get("purl"))),
                        vulnerability=dict(id=vuln_id, source=str(v.get("source") or "UNKNOWN"),
                                           severity=severity_of(v.get("severity")), cvss=cvss_of(v)),
                        analysis_state=states.get((comp_uuid, vuln_uuid), "not_set"),
                        source_url=(f"{self._public_url}/vulnerabilities/{v.get('source')}/{vuln_id}"
                                    if self._public_url and v.get("source") else None),
                        retrieved_at=now))
                except (KeyError, TypeError, AttributeError, ValidationError):
                    raise _malformed() from None
        out.sort(key=lambda p: (_SEV_RANK[p.vulnerability.severity], -(p.vulnerability.cvss or -1.0), p.id))
        return out

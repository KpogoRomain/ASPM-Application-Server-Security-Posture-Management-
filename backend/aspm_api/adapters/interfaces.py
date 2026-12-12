"""WP4 service interfaces: typed Protocols and the pydantic models they return.

Source of truth: contracts/openapi.yaml 1.2.0 (components.schemas) and CONTRACTS-001 sections 5.1-5.3, 5.7, 8.
Nothing here talks to the network. Implementations arrive in steps A to D.

Conventions (read before consuming):

* SYNCHRONOUS API. The orchestrator clients and `requests` are blocking, so every method blocks.  [PROPOSED]
  FastAPI routes must be declared `def` (run in the thread pool) or call these through `run_in_threadpool`.
* Each service talks to ONE upstream. WP1 builds `meta.sources`, `meta.partial` and `meta.aggregation`
  from what happens: an `UpstreamUnavailable` from one service must never fail an unrelated endpoint.
* Services return the contract models below, never raw upstream payloads.
* Errors are the exceptions at the bottom of the file. WP1 maps them to the API error codes:
  `UpstreamUnavailable` -> UPSTREAM_UNAVAILABLE (502, details[0].source), `NotFound` -> NOT_FOUND,
  `ValidationFailed` -> VALIDATION_ERROR (422), `AlreadyExists` -> CONFLICT (409).
* Models reject unknown fields (extra="forbid"), like the schemas (`additionalProperties: false`).
* Datetimes must be timezone-aware; they serialise as UTC with `Z` (`2026-12-05T10:00:00Z`).
* No secret ever appears in a model, an exception message or an audit record.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, timezone
from typing import Annotated, Any, Generic, Literal, Mapping, Optional, Protocol, TypeVar, runtime_checkable

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, PlainSerializer

# --------------------------------------------------------------------------- shared types


def _to_utc(value: Any) -> datetime:
    if isinstance(value, str):
        value = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if not isinstance(value, datetime):
        raise ValueError("expected an ISO-8601 date-time")
    if value.tzinfo is None:
        raise ValueError("naive datetime not allowed; give a timezone-aware value (UTC)")
    return value.astimezone(timezone.utc)


def _format_utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


UtcDatetime = Annotated[
    datetime,
    BeforeValidator(_to_utc),
    PlainSerializer(_format_utc, return_type=str, when_used="json"),
]

Severity = Literal["critical", "high", "medium", "low", "info"]
DepSeverity = Literal["critical", "high", "medium", "low", "info", "unassigned"]   # contract 1.2.2: DT only
Priority = Literal["p1", "p2", "p3", "p4", "p5"]
FindingStatus = Literal["active", "mitigated", "false_positive", "risk_accepted", "out_of_scope", "duplicate"]
Environment = Literal["production", "preproduction"]
SourceId = Literal["defectdojo", "dependency_track", "wazuh"]
Aggregation = Literal["per_origin", "unique_cve_per_asset"]
Criticality = Literal["very high", "high", "medium", "low", "very low"]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


T = TypeVar("T")


class Page(BaseModel, Generic[T]):
    """One page of a list. WP1 turns it into `data` plus `meta.page|page_size|total`."""
    items: list[T]
    page: int = Field(ge=1)
    page_size: int = Field(ge=1, le=200)
    total: int = Field(ge=0)


# --------------------------------------------------------------------------- 5.2 Finding (DefectDojo)


class FindingAsset(_Model):
    id: str
    name: str


class EngagementRef(_Model):
    id: str
    name: str


class Finding(_Model):
    id: str = Field(pattern=r"^dojo-[0-9]+$")
    external_id: str
    source: Literal["defectdojo"]
    origin: str
    title: str
    description: Optional[str]
    severity: Severity
    original_severity: Optional[Severity]
    priority: Optional[Priority]
    status: FindingStatus
    asset: FindingAsset
    environment: Optional[Environment]
    engagement: EngagementRef
    test_id: Optional[str]
    component: Optional[str]
    cve: list[str]
    epss_score: Optional[float]
    epss_percentile: Optional[float]
    known_exploited: bool
    kev_date: Optional[date]
    first_seen: Optional[UtcDatetime]
    last_seen: Optional[UtcDatetime]
    remediation: Optional[str]
    source_url: Optional[str]
    retrieved_at: UtcDatetime


class FindingFilters(_Model):
    """Query filters of GET /findings and GET /assets/{id}/findings (`asset` is set by the route)."""
    asset: Optional[str] = None
    priority: Optional[Priority] = None
    severity: Optional[Severity] = None
    status: Optional[FindingStatus] = None
    origin: Optional[str] = None
    environment: Optional[Environment] = None
    cve: Optional[str] = None
    kev: Optional[bool] = None
    q: Optional[str] = None


FINDING_SORT_FIELDS = frozenset({"priority", "severity", "epss_score", "first_seen"})


class PriorityCounts(_Model):
    p1: int
    p2: int
    p3: int
    p4: int
    p5: int
    unprioritized: int


class SeverityCounts(_Model):
    critical: int
    high: int
    medium: int
    low: int
    info: int


class FindingsSummary(_Model):
    """Counts for DashboardSummary.findings. [PROPOSED] new method, see FindingsService.summary.

    `aggregation` is how duplicates across origins were handled; WP1 copies it to `meta.aggregation`.
    """
    open_total: int
    by_priority: PriorityCounts
    by_severity: SeverityCounts
    known_exploited: int
    aggregation: Aggregation


# --------------------------------------------------------------------------- 5.3 Dependency-Track


class DependencyProjectMetrics(_Model):
    critical: int
    high: int
    medium: int
    low: int
    unassigned: int
    components: int


class DependencyProject(_Model):
    uuid: str
    name: str
    version: Optional[str]
    asset_id: Optional[str]
    last_bom_import: Optional[UtcDatetime]
    metrics: DependencyProjectMetrics
    source_url: Optional[str]
    retrieved_at: UtcDatetime


class DependencyComponent(_Model):
    uuid: str
    name: str
    version: Optional[str]
    purl: Optional[str]
    vulnerability_count: int
    retrieved_at: UtcDatetime


class DepVulnProject(_Model):
    uuid: str
    name: str
    version: Optional[str]
    asset_id: Optional[str]


class DepVulnComponent(_Model):
    uuid: str
    name: str
    version: Optional[str]
    purl: Optional[str]


class DepVulnDetail(_Model):
    id: str
    source: str
    severity: DepSeverity
    cvss: Optional[float]


class DependencyVulnerability(_Model):
    """Never merged with a Dojo finding. `analysis_state` is the DT state in lower case.  [PROPOSED]"""
    id: str = Field(pattern=r"^dt-")
    source: Literal["dependency_track"]
    project: DepVulnProject
    component: DepVulnComponent
    vulnerability: DepVulnDetail
    analysis_state: str
    source_url: Optional[str]
    retrieved_at: UtcDatetime


# --------------------------------------------------------------------------- 5.7 Health


class IntegrationHealth(_Model):
    id: Literal["defectdojo", "dependency_track", "wazuh", "docker", "gvm", "smtp", "feeds", "state_db"]
    status: Literal["ok", "warn", "fail", "disabled", "unknown"]
    detail: str
    checked_at: UtcDatetime
    latency_ms: Optional[int]


IntegrationId = Literal["defectdojo", "dependency_track", "wazuh", "docker", "gvm", "smtp", "feeds", "state_db"]


# --------------------------------------------------------------------------- Monitoring (Wazuh)


class MonitoringAgentCounts(_Model):
    total: int
    active: int
    disconnected: int


class MonitoringVulnCounts(_Model):
    critical: int
    high: int
    medium: int
    low: int


class MonitoringSummary(_Model):
    agents: Optional[MonitoringAgentCounts]
    vulnerabilities: Optional[MonitoringVulnCounts]


class MonitoringAgent(_Model):
    id: str
    name: str
    status: str
    ip: Optional[str]
    os: Optional[str]
    last_keepalive: Optional[UtcDatetime]
    category: Literal["agent"]


class MonitoringVulnerability(_Model):
    agent_id: str
    agent_name: str
    cve: str
    severity: Severity
    package: Optional[str]
    detected_at: Optional[UtcDatetime]
    category: Literal["vulnerability"]


# --------------------------------------------------------------------------- 5.1 Asset (write results) and bodies


class AssetTargets(_Model):
    prod_url: Optional[str]
    preprod_url: Optional[str]
    repo: Optional[str]
    repo_ref: str
    images: list[str]
    hosts: list[str]
    servers: list[str]
    wazuh_agents: list[str]


class AssetScheduleEntry(_Model):
    tool: str
    profile: str
    environment: Environment
    target_field: str
    every: str


class AssetAuthorization(_Model):
    ref: str
    expires: date


class Asset(_Model):
    """What every write returns (AssetResponse). `last_scan_at` and `next_scan_at` come from state.db and the
    scheduler, which WP4 does not read: write results carry null there and WP1 fills them.  [PROPOSED]"""
    id: str
    external_id: str
    name: str
    type: Literal["application", "server"]
    kind: Literal["app", "server"]
    product_type: str
    criticality: str
    criticality_weight: int
    tags: list[str]
    targets: AssetTargets
    tool_options: dict[str, Any]
    has_credential: bool
    status: Literal["active", "paused", "invalid"]
    environments: list[Environment]
    schedule: list[AssetScheduleEntry]
    authorization: Optional[AssetAuthorization]
    errors: list[str]
    warnings: list[str]
    last_scan_at: Optional[UtcDatetime]
    next_scan_at: Optional[UtcDatetime]
    source: Literal["defectdojo"]
    synced_at: Optional[UtcDatetime]


class AssetCreate(_Model):
    """POST /assets body (contract 1.2.1: criticality has five values; "none" was removed)."""
    name: str
    kind: Literal["app", "server"]
    criticality: Criticality
    prod_url: Optional[str] = None
    preprod_url: Optional[str] = None
    repo: Optional[str] = None
    repo_ref: Optional[str] = None
    images: Optional[list[str]] = None
    hosts: Optional[list[str]] = None
    servers: Optional[list[str]] = None
    wazuh_agent: Optional[str] = None
    scans: Optional[list[str]] = None


class AssetUpdate(_Model):
    """PATCH /assets/{id} body. A missing field or null leaves the value alone; "" removes a scalar
    (same as `asset_admin.apply_edits`). `cadence[tool] = null` removes that override."""
    prod_url: Optional[str] = None
    preprod_url: Optional[str] = None
    repo: Optional[str] = None
    repo_ref: Optional[str] = None
    wazuh_agent: Optional[str] = None
    add_images: Optional[list[str]] = None
    remove_images: Optional[list[str]] = None
    add_hosts: Optional[list[str]] = None
    remove_hosts: Optional[list[str]] = None
    add_servers: Optional[list[str]] = None
    remove_servers: Optional[list[str]] = None
    criticality: Optional[str] = None
    cadence: Optional[dict[str, Optional[str]]] = None


class AssetScanTags(_Model):
    """PUT /assets/{id}/scans body: tools to add and to remove (a delta, not a full replacement)."""
    add: list[str] = Field(default_factory=list)
    remove: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------------- errors


class AdapterError(Exception):
    """Base of everything the adapters raise on purpose."""


class UpstreamUnavailable(AdapterError):
    """One integration failed (timeout, 401/403, malformed payload, unreachable). Affects that source only.

    The message is built from `source` and `reason` ONLY. Raw upstream text (URLs, bodies, tokens) is never
    accepted, so it cannot reach a response or a log.
    """
    REASONS = ("timeout", "unreachable", "unauthorized", "forbidden", "malformed", "not_configured", "error")

    def __init__(self, source: SourceId, reason: str = "error"):
        if reason not in self.REASONS:
            reason = "error"
        self.source = source
        self.reason = reason
        super().__init__(f"{source} unavailable ({reason})")


class NotFound(AdapterError):
    def __init__(self, resource: str):
        self.resource = resource
        super().__init__(f"{resource} not found")


class AlreadyExists(AdapterError):
    def __init__(self, resource: str):
        self.resource = resource
        super().__init__(f"{resource} already exists")


@dataclass(frozen=True)
class ErrorDetail:
    field: Optional[str]
    reason: str


class ValidationFailed(AdapterError):
    """Input rejected by the orchestrator's validators or by the sort/filter rules. `details` -> VALIDATION_ERROR."""

    def __init__(self, details: list[ErrorDetail]):
        self.details = list(details)
        super().__init__("; ".join(d.reason for d in self.details) or "invalid input")


def parse_sort(sort: Optional[str], allowed: frozenset[str]) -> Optional[tuple[str, bool]]:
    """'field' or '-field' -> (field, descending). None -> None. Anything else -> ValidationFailed."""
    if not sort:
        return None
    desc = sort.startswith("-")
    name = sort[1:] if desc else sort
    if name not in allowed:
        raise ValidationFailed([ErrorDetail("sort", f"must be one of: {', '.join(sorted(allowed))} (optional '-' prefix)")])
    return name, desc


# --------------------------------------------------------------------------- audit (IF-1)


class AuditRecorder(Protocol):
    """WP3's `aspm_api.security.audit_record` (verified by the coordinator in WP3's code).

    The actor, source IP and request id come from WP3's request context, NOT from arguments.
    `outcome` is success | failure | denied. Asset actions: asset.create, asset.update, asset.pause,
    asset.resume, asset.scans.update. `metadata` never holds secrets or full request bodies.
    """

    def __call__(self, action: str, resource_type: str, resource_id: Optional[str], outcome: str,
                 metadata: Optional[dict] = None) -> None: ...


# --------------------------------------------------------------------------- services


@runtime_checkable
class FindingsService(Protocol):
    """DefectDojo read adapter (step A). Raises UpstreamUnavailable("defectdojo"), NotFound, ValidationFailed."""

    def list(self, filters: FindingFilters, *, page: int = 1, page_size: int = 25,
             sort: Optional[str] = None) -> Page[Finding]: ...

    def get(self, finding_id: str) -> Finding: ...

    def summary(self) -> FindingsSummary:
        """[PROPOSED] The dashboard needs counts without paging every finding. Default aggregation is
        `unique_cve_per_asset` for CVE findings (CONTRACTS-001 5.2)."""
        ...


@runtime_checkable
class DependencyService(Protocol):
    """Dependency-Track read adapter (step B). Raises UpstreamUnavailable("dependency_track"), NotFound."""

    def projects(self, *, q: Optional[str] = None, asset: Optional[str] = None, page: int = 1,
                 page_size: int = 25) -> Page[DependencyProject]: ...

    def project(self, uuid: str) -> DependencyProject:
        """[PROPOSED] needed by GET /dependencies/projects/{uuid}; not in the brief's method list."""
        ...

    def components(self, uuid: str, *, page: int = 1, page_size: int = 25) -> Page[DependencyComponent]: ...

    def vulnerabilities(self, uuid: str, *, severity: Optional[DepSeverity] = None, page: int = 1,
                        page_size: int = 25) -> Page[DependencyVulnerability]: ...


@runtime_checkable
class MonitoringService(Protocol):
    """Wazuh read adapter (step C: agents and vulnerabilities only). Raises UpstreamUnavailable("wazuh")."""

    def summary(self) -> MonitoringSummary: ...

    def agents(self, *, page: int = 1, page_size: int = 25) -> Page[MonitoringAgent]: ...

    def vulnerabilities(self, *, severity: Optional[Severity] = None, agent: Optional[str] = None,
                        page: int = 1, page_size: int = 25) -> Page[MonitoringVulnerability]: ...


@runtime_checkable
class HealthService(Protocol):
    """Integration checks (step A). Never raises for an unhealthy integration: it returns status fail/warn."""

    def check_all(self) -> list[IntegrationHealth]: ...

    def check(self, integration_id: IntegrationId) -> IntegrationHealth:
        """[PROPOSED] needed by POST /integrations/{id}/check. Unknown id -> NotFound."""
        ...


@runtime_checkable
class AssetWriteService(Protocol):
    """Asset writes through the SEPARATE Dojo write credential (step D). Every call records an audit event
    (success or failure) through the injected `AuditRecorder`; WP3's context says who acted.

    Raises ValidationFailed (orchestrator validators), NotFound, AlreadyExists, UpstreamUnavailable("defectdojo").
    """

    def create(self, body: AssetCreate) -> Asset: ...

    def update(self, asset_id: str, body: AssetUpdate) -> Asset: ...

    def pause(self, asset_id: str) -> Asset: ...

    def resume(self, asset_id: str) -> Asset: ...

    def set_scans(self, asset_id: str, body: AssetScanTags) -> Asset:
        """`add` and `remove` are tool NAMES (nuclei, trivy); the server writes the scan:<tool> tags."""
        ...

    def set_cadence(self, asset_id: str, tool: str, every: Optional[str]) -> Asset:
        """[PROPOSED] for PATCH /schedules/{asset_id}/{tool}. `every` is a whole number then m, h or d; None removes
        the override. Same effect and audit action (asset.update) as update(cadence={tool: every})."""
        ...

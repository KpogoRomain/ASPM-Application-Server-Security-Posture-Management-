"""openapi.yaml DashboardSummary and IntegrationHealth."""
from typing import Literal, Optional

from pydantic import BaseModel


class ByPriority(BaseModel):
    p1: int
    p2: int
    p3: int
    p4: int
    p5: int
    unprioritized: int


class BySeverity(BaseModel):
    critical: int
    high: int
    medium: int
    low: int
    info: int


class FindingsSummary(BaseModel):
    open_total: int
    by_priority: ByPriority
    by_severity: BySeverity
    known_exploited: int


class AssetsSummary(BaseModel):
    total: int
    active: int
    paused: int
    invalid: int


class Scans7d(BaseModel):
    completed: int
    failed: int
    running: int


class IntegrationHealth(BaseModel):
    id: Literal["defectdojo", "dependency_track", "wazuh", "docker", "gvm", "smtp", "feeds", "state_db"]
    status: Literal["ok", "warn", "fail", "disabled", "unknown"]
    detail: str
    checked_at: str
    latency_ms: Optional[int]


class DashboardSummary(BaseModel):
    findings: Optional[FindingsSummary]      # null while its source is unavailable, never zeros (1.2.1)
    assets: AssetsSummary
    scans_7d: Scans7d
    stale_coverage: int
    integrations: list[IntegrationHealth]

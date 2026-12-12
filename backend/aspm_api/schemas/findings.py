"""openapi.yaml Finding (delivered by WP4's FindingsPort, validated here before it leaves the API)."""
from typing import Literal, Optional

from pydantic import BaseModel

from .assets import Environment

Severity = Literal["critical", "high", "medium", "low", "info"]


class Ref(BaseModel):
    id: str
    name: str


class Finding(BaseModel):
    id: str
    external_id: str
    source: Literal["defectdojo"]
    origin: str
    title: str
    description: Optional[str]
    severity: Severity
    original_severity: Optional[Severity]
    priority: Optional[Literal["p1", "p2", "p3", "p4", "p5"]]
    status: Literal["active", "mitigated", "false_positive", "risk_accepted", "out_of_scope", "duplicate"]
    asset: Ref
    environment: Optional[Environment]
    engagement: Ref
    test_id: Optional[str]
    component: Optional[str]
    cve: list[str]
    epss_score: Optional[float]
    epss_percentile: Optional[float]
    known_exploited: bool
    kev_date: Optional[str]
    first_seen: Optional[str]
    last_seen: Optional[str]
    remediation: Optional[str]
    source_url: Optional[str]
    retrieved_at: str

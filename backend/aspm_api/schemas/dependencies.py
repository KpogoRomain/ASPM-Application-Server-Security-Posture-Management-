"""openapi.yaml DependencyProject / DependencyComponent / DependencyVulnerability."""
from typing import Literal, Optional

DepSeverity = Literal["critical", "high", "medium", "low", "info", "unassigned"]     # contract 1.2.2

from pydantic import BaseModel



class ProjectMetrics(BaseModel):
    critical: int
    high: int
    medium: int
    low: int
    unassigned: int
    components: int


class DependencyProject(BaseModel):
    uuid: str
    name: str
    version: Optional[str]
    asset_id: Optional[str]
    last_bom_import: Optional[str]
    metrics: ProjectMetrics
    source_url: Optional[str]
    retrieved_at: str


class DependencyComponent(BaseModel):
    uuid: str
    name: str
    version: Optional[str]
    purl: Optional[str]
    vulnerability_count: int
    retrieved_at: str


class VulnProject(BaseModel):
    uuid: str
    name: str
    version: Optional[str]
    asset_id: Optional[str]


class VulnComponent(BaseModel):
    uuid: str
    name: str
    version: Optional[str]
    purl: Optional[str]


class VulnDetail(BaseModel):
    id: str
    source: str
    severity: DepSeverity
    cvss: Optional[float]


class DependencyVulnerability(BaseModel):
    id: str
    source: Literal["dependency_track"]
    project: VulnProject
    component: VulnComponent
    vulnerability: VulnDetail
    analysis_state: str
    source_url: Optional[str]
    retrieved_at: str

"""openapi.yaml Asset. Dates are strings already in Z form; nullable fields are required (never omitted)."""
from typing import Any, Literal, Optional

from pydantic import BaseModel

Environment = Literal["production", "preproduction"]


class AssetTargets(BaseModel):
    prod_url: Optional[str]
    preprod_url: Optional[str]
    repo: Optional[str]
    repo_ref: str
    images: list[str]
    hosts: list[str]
    servers: list[str]
    wazuh_agents: list[str]


class AssetScheduleItem(BaseModel):
    tool: str
    profile: str
    environment: Environment
    target_field: str
    every: str


class AssetAuthorization(BaseModel):
    ref: str
    expires: str


class Asset(BaseModel):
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
    schedule: list[AssetScheduleItem]
    authorization: Optional[AssetAuthorization]
    errors: list[str]
    warnings: list[str]
    last_scan_at: Optional[str]
    next_scan_at: Optional[str]
    source: Literal["defectdojo"]
    synced_at: Optional[str]

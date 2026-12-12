"""Request bodies of the asset write routes (openapi.yaml AssetCreate / AssetUpdate / AssetScanTags / ScheduleUpdate).

Strictly typed (contract 1.2.5): no coercion, unknown fields are refused. WP4's own models (aspm_api.adapters.interfaces)
are built from these after validation. The orchestrator's validators behind WP4 have the last word on content."""
from typing import Literal, Optional

from pydantic import StrictStr, field_validator

from ..validation import valid_cadence
from . import StrictModel


def _check_cadence(value):
    if value is not None and not valid_cadence(value):
        raise ValueError("a whole number then m, h or d (30m, 12h, 7d)")
    return value


class AssetCreateRequest(StrictModel):
    name: StrictStr
    kind: Literal["app", "server"]
    criticality: Literal["very high", "high", "medium", "low", "very low"]
    prod_url: Optional[StrictStr] = None
    preprod_url: Optional[StrictStr] = None
    repo: Optional[StrictStr] = None
    repo_ref: Optional[StrictStr] = None
    images: Optional[list[StrictStr]] = None
    hosts: Optional[list[StrictStr]] = None
    servers: Optional[list[StrictStr]] = None
    wazuh_agent: Optional[StrictStr] = None
    scans: Optional[list[StrictStr]] = None             # tool NAMES; the server writes the scan:<tool> tags


class AssetUpdateRequest(StrictModel):
    prod_url: Optional[StrictStr] = None
    preprod_url: Optional[StrictStr] = None
    repo: Optional[StrictStr] = None
    repo_ref: Optional[StrictStr] = None
    wazuh_agent: Optional[StrictStr] = None
    add_images: Optional[list[StrictStr]] = None
    remove_images: Optional[list[StrictStr]] = None
    add_hosts: Optional[list[StrictStr]] = None
    remove_hosts: Optional[list[StrictStr]] = None
    add_servers: Optional[list[StrictStr]] = None
    remove_servers: Optional[list[StrictStr]] = None
    criticality: Optional[StrictStr] = None
    cadence: Optional[dict[StrictStr, Optional[StrictStr]]] = None     # tool -> duration; null removes the override

    @field_validator("cadence")
    @classmethod
    def _cadence(cls, value):
        for tool, every in (value or {}).items():
            _check_cadence(every)
        return value


class AssetScanTagsRequest(StrictModel):
    add: list[StrictStr] = []
    remove: list[StrictStr] = []


class ScheduleUpdateRequest(StrictModel):
    every: Optional[StrictStr]                          # required, nullable: null removes the override

    @field_validator("every")
    @classmethod
    def _every(cls, value):
        return _check_cadence(value)

"""Schemas of /system/* (openapi.yaml SystemInfo)."""
from typing import Literal, Optional

from pydantic import BaseModel


class HealthData(BaseModel):
    status: Literal["ok"]


class Features(BaseModel):
    scan_cancel: bool
    findings_triage: bool
    reports_send: bool


class SystemInfo(BaseModel):
    api_version: str
    contract_version: str
    orchestrator_schema_version: Optional[int]
    timezone: str
    features: Features

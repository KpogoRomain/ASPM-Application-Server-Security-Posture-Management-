"""openapi.yaml Scan."""
from typing import Literal, Optional

from pydantic import BaseModel

from .assets import Environment


class ScanError(BaseModel):
    code: Literal["STEP_FAILED", "TIMEOUT", "INTERRUPTED", "IMPORT_FAILED", "UPSTREAM", "UNEXPECTED",
                  "REJECTED", "EXPIRED"]
    message: str


class ScanResult(BaseModel):
    dojo_test_id: Optional[str]
    findings_total: Optional[int]


class Scan(BaseModel):
    id: str
    run_id: Optional[int]
    trigger: Literal["user", "scheduler", "cli"]
    asset_id: str
    scanner: str
    profile: str
    environment: Environment
    target: str
    requested_by: Optional[str]
    requested_at: str
    status: Literal["requested", "queued", "running", "completed", "failed", "cancelled"]
    stage: Optional[str]
    queue_reason: Optional[str]
    progress: Optional[float]
    started_at: Optional[str]
    updated_at: Optional[str]
    finished_at: Optional[str]
    attempt: int
    exit_code: Optional[int]
    error: Optional[ScanError]
    result: ScanResult

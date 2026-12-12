"""openapi.yaml ScheduleEntry."""
from typing import Literal, Optional

from pydantic import BaseModel

from .assets import Environment


class ScheduleEntry(BaseModel):
    asset_id: str
    tool: str
    profile: str
    environment: Environment
    target: str
    every: str
    last_success_at: Optional[str]
    next_due_at: Optional[str]
    decision: Literal["run", "wait", "skip"]
    reason: str
    consecutive_failures: int

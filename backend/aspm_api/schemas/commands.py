"""openapi.yaml CommandDefinition / CommandParameter / CommandRun / CommandExecuteRequest."""
from typing import Any, Literal, Optional

from pydantic import BaseModel

from . import StrictModel


class CommandParameter(BaseModel):
    name: str
    type: Literal["string", "integer", "boolean", "enum"]
    required: bool
    description: str
    values: Optional[list[str]] = None            # only present for enums (not nullable in the contract)


class CommandDefinition(BaseModel):
    id: str
    description: str
    permission: str
    parameters: list[CommandParameter]
    timeout_seconds: int
    single_flight: bool
    available: bool
    unavailable_reason: Optional[str]


class CommandRun(BaseModel):
    id: str
    command_id: str
    status: Literal["queued", "running", "succeeded", "failed", "timed_out"]
    requested_by: str
    started_at: Optional[str]
    finished_at: Optional[str]
    output: Optional[str]
    output_truncated: bool
    error: Optional[str]


class CommandExecuteRequest(StrictModel):
    parameters: Optional[dict[str, Any]] = None

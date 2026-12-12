"""Request body of POST /scans (openapi ScanRequest). Unknown fields are rejected, and so is an explicit null."""
from __future__ import annotations

from typing import Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator


class ScanRequestIn(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    asset_id: str = Field(min_length=1, max_length=255)
    scanner: str = Field(min_length=1, max_length=64)
    profile: str = Field(min_length=1, max_length=64)
    target: Optional[str] = Field(default=None, min_length=1, max_length=2048)

    @model_validator(mode="before")
    @classmethod
    def _no_null_target(cls, data):
        if isinstance(data, dict) and "target" in data and data["target"] is None:
            raise ValueError("target must be a string when present")
        return data

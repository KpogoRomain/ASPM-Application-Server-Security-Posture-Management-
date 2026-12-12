"""openapi.yaml ReportFile / ReportGenerateRequest."""
from typing import Literal, Optional

from pydantic import BaseModel, StrictBool, StrictStr

from . import StrictModel


class ReportFile(BaseModel):
    id: str
    period_kind: Literal["quarter", "month", "90d"]
    period_start: str
    period_end: str
    language: Literal["en", "fr"]
    format: Literal["pdf", "html"]
    size_bytes: int
    created_at: str
    sample: bool


class ReportGenerateRequest(StrictModel):
    """--send and --out are not exposed in v1 (CONTRACTS-001 8.5): StrictModel rejects them as unknown fields."""
    period: Optional[Literal["quarter", "month", "90d"]] = None
    lang: Optional[Literal["en", "fr", "both"]] = None
    as_of: Optional[StrictStr] = None            # YYYY-MM-DD: checked as a real, non-future date by the command registry
    sample: Optional[StrictBool] = None
    html_only: Optional[StrictBool] = None

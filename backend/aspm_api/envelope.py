"""Response envelope (CONTRACTS-001 section 1, openapi.yaml Meta / ListMeta).

  {"data": ..., "meta": {"request_id": ...}}
  lists add meta.page, page_size, total
  aggregating endpoints add meta.sources, meta.partial and (findings/dashboard) meta.aggregation
Keys with no value are left out of `meta`; `data` is never filtered, so contract nulls stay present.
"""
from __future__ import annotations

from typing import Any, Generic, Literal, Optional, TypeVar

from fastapi import Request
from pydantic import BaseModel, ConfigDict, model_serializer

from .sources import sources_meta  # noqa: F401  (re-exported for the routes)

T = TypeVar("T")


class _DropNone(BaseModel):
    @model_serializer(mode="wrap")
    def _drop_none(self, handler):
        d = handler(self)
        return {k: v for k, v in d.items() if v is not None}


class SourceStatus(_DropNone):
    status: Literal["ok", "unavailable"]
    error: Optional[str] = None


class Meta(_DropNone):
    model_config = ConfigDict(extra="forbid")
    request_id: str
    sources: Optional[dict[str, SourceStatus]] = None
    partial: Optional[bool] = None
    aggregation: Optional[Literal["per_origin", "unique_cve_per_asset"]] = None


class ListMeta(Meta):
    page: int
    page_size: int
    total: int


class Envelope(BaseModel, Generic[T]):
    data: T
    meta: Meta


class ListEnvelope(BaseModel, Generic[T]):
    data: list[T]
    meta: ListMeta


def request_id_of(request: Request) -> str:
    return getattr(request.state, "request_id", "unknown")


def envelope(request: Request, data: Any, **meta: Any) -> dict[str, Any]:
    """{"data": data, "meta": {...}}; extra keyword arguments become meta fields."""
    return {"data": data, "meta": {"request_id": request_id_of(request), **meta}}


def list_envelope(request: Request, items: list[Any], *, page: int, page_size: int, total: int,
                  **meta: Any) -> dict[str, Any]:
    return envelope(request, items, page=page, page_size=page_size, total=total, **meta)

"""Pagination and sorting helpers (CONTRACTS-001 section 1).

page starts at 1; page_size default 25, max 200; sort=field or sort=-field (one field).
Out-of-range values are rejected with VALIDATION_ERROR, not silently clamped.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Optional, Sequence

from .errors import ApiError

DEFAULT_PAGE_SIZE = 25
MAX_PAGE_SIZE = 200


@dataclass(frozen=True)
class PageParams:
    page: int = 1
    page_size: int = DEFAULT_PAGE_SIZE
    sort: Optional[str] = None

    @property
    def offset(self) -> int:
        return (self.page - 1) * self.page_size


def validate_page_params(page: int, page_size: int, sort: Optional[str] = None) -> PageParams:
    problems = []
    if page < 1:
        problems.append({"field": "page", "reason": "must be 1 or more"})
    if not 1 <= page_size <= MAX_PAGE_SIZE:
        problems.append({"field": "page_size", "reason": f"must be between 1 and {MAX_PAGE_SIZE}"})
    if sort and not sort.lstrip("-"):
        problems.append({"field": "sort", "reason": "expected a field name, optionally prefixed with '-'"})
    if problems:
        raise ApiError("VALIDATION_ERROR", "Invalid pagination parameters", details=problems)
    return PageParams(page, page_size, sort or None)


def parse_sort(sort: Optional[str], allowed: Sequence[str],
               default: Optional[str] = None) -> tuple[Optional[str], bool]:
    """Return (field, descending). `sort` may be 'field' or '-field'; unknown fields are rejected."""
    raw = sort or default
    if not raw:
        return None, False
    desc = raw.startswith("-")
    name = raw[1:] if desc else raw
    if name not in allowed:
        raise ApiError("VALIDATION_ERROR", "Invalid sort field",
                       details=[{"field": "sort", "reason": f"allowed: {', '.join(allowed)}"}])
    return name, desc


def sort_items(items: Sequence[Any], key_funcs: dict[str, Callable[[Any], Any]], sort: Optional[str],
               default: Optional[str] = None) -> list[Any]:
    """Stable sort on one field. Missing values (None) always go last, ascending or descending."""
    name, desc = parse_sort(sort, list(key_funcs), default)
    out = list(items)
    if name is None:
        return out
    key = key_funcs[name]
    present = [x for x in out if key(x) is not None]
    missing = [x for x in out if key(x) is None]
    present.sort(key=key, reverse=desc)       # list.sort is stable, also with reverse=True
    return present + missing


def paginate(items: Sequence[Any], params: PageParams) -> tuple[list[Any], int]:
    """(items of the requested page, total)."""
    total = len(items)
    return list(items[params.offset: params.offset + params.page_size]), total

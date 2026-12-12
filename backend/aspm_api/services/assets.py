"""Filtering and sorting of the asset list (pure functions on contract dicts)."""
from __future__ import annotations

from typing import Any, Optional, Sequence

from ..pagination import sort_items

ASSET_SORT_FIELDS = ("name", "criticality_weight", "last_scan_at", "next_scan_at")
_KEYS = {
    "name": lambda a: a["name"].lower(),
    "criticality_weight": lambda a: a["criticality_weight"],
    "last_scan_at": lambda a: a["last_scan_at"],        # Z strings sort chronologically; None goes last
    "next_scan_at": lambda a: a["next_scan_at"],
}


def filter_assets(items: Sequence[dict[str, Any]], *, q: Optional[str] = None, status: Optional[str] = None,
                  type_: Optional[str] = None, criticality: Optional[str] = None) -> list[dict[str, Any]]:
    """q: case-insensitive substring of the name or of a tag [PROPOSED: the contract does not say what q searches].
    criticality: case-insensitive exact match ("high", "very high")."""
    needle = q.strip().lower() if q else ""
    crit = criticality.strip().lower() if criticality else ""
    out = []
    for a in items:
        if status and a["status"] != status:
            continue
        if type_ and a["type"] != type_:
            continue
        if crit and a["criticality"].lower() != crit:
            continue
        if needle and needle not in a["name"].lower() and not any(needle in t.lower() for t in a["tags"]):
            continue
        out.append(a)
    return out


def sort_assets(items: Sequence[dict[str, Any]], sort: Optional[str]) -> list[dict[str, Any]]:
    """Default order: name. Raises ApiError VALIDATION_ERROR for a field that is not allowed."""
    return sort_items(items, _KEYS, sort, default="name")

"""The integration strip: WP4's health checks plus our own read-only state.db probe (pure helpers)."""
from __future__ import annotations

from typing import Any, Iterable

INTEGRATION_ORDER = ("defectdojo", "dependency_track", "wazuh", "docker", "gvm", "smtp", "feeds", "state_db")


def dump(model: Any) -> dict[str, Any]:
    """WP4 returns pydantic models: JSON mode (Z dates), by alias."""
    return model.model_dump(mode="json", by_alias=True)


def merge_health(items: Iterable[Any], reader) -> list[dict[str, Any]]:
    """IntegrationHealth dicts in the fixed order. WP4's result wins for every id it reports; if it does not report
    state_db, a real read-only probe of state.db fills it in. Never a made-up status."""
    by_id: dict[str, dict[str, Any]] = {}
    for item in items:
        d = dump(item)
        by_id[d["id"]] = d
    if "state_db" not in by_id:
        by_id["state_db"] = reader.state_db_health()
    return [by_id[i] for i in INTEGRATION_ORDER if i in by_id]

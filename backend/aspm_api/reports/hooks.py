"""Post-run behaviour of report.generate: protect real reports from samples and flag the samples."""
from __future__ import annotations

from datetime import date
from typing import Any, Callable, Optional

from ..errors import ApiError
from .files import mark_sample, stems_present


def report_hook_factory(reader) -> Callable[[dict[str, Any]], Optional[Callable]]:
    """For CommandService.register_hook('report.generate', ...).

    A sample report is named exactly like a real one, so it could silently replace the directors' report for that
    period. Before a sample run starts, its planned file names are computed with the orchestrator's own naming and
    the request is refused (409) if any of them exists. After a successful sample run the new files are recorded
    in the sample index so the listing can flag them."""
    def factory(params: dict[str, Any]):
        if not params.get("sample"):
            return None
        as_of = date.fromisoformat(params["as_of"]) if params.get("as_of") else None
        names = reader.report_targets(params.get("period"), params.get("lang"), as_of, bool(params.get("html_only")))
        clash = stems_present(reader.reports_dir, names)
        if clash:
            raise ApiError("CONFLICT", "A report with this name already exists and a sample would replace it",
                           details=[{"field": "sample", "reason": "would replace an existing report"}])

        def after(_result) -> None:
            mark_sample(reader.reports_dir, names)
        return after
    return factory

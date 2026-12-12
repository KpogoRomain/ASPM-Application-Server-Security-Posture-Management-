"""The API's reading of report file names agrees with the orchestrator's own period and naming code.
Needs the `aspm` package and its dependencies."""
import calendar
from datetime import date, timedelta

import pytest

from aspm.report_metrics import make_period
from aspm.report_render import basename
from aspm_api.reports.files import parse_name

DAYS = [date(2026, 1, 1), date(2026, 1, 31), date(2026, 3, 31), date(2026, 4, 1), date(2026, 6, 30), date(2026, 7, 15),
        date(2026, 12, 7), date(2026, 12, 31), date(2025, 2, 28), date(2024, 3, 1), date(2024, 2, 29)]


@pytest.mark.parametrize("kind", ["quarter", "month", "90d"])
def test_periods_in_a_file_name_equal_the_orchestrators_period(kind):
    for day in DAYS:
        period = make_period(kind, day)
        meta = parse_name(f"{basename(period, day)}-en.pdf")
        assert meta is not None, (kind, day)
        assert meta["period_kind"] == kind
        assert meta["period_start"] == period.start.isoformat() and meta["period_end"] == period.end.isoformat(), (kind, day)

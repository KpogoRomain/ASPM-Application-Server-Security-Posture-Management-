import pytest

from aspm_api import errors
from aspm_api.contracts import load_error_registry
from aspm_api.errors import ApiError
from aspm_api.services.assets import filter_assets, sort_assets
from aspm_api.tests.factories import api_asset, three_assets


@pytest.fixture(autouse=True)
def _registry(contracts_dir):
    errors.set_registry(load_error_registry(contracts_dir))


def names(items):
    return [a["name"] for a in items]


def test_filters():
    a = three_assets()
    assert names(filter_assets(a, status="paused")) == ["old-site"]
    assert names(filter_assets(a, type_="server")) == ["db-01"]
    assert names(filter_assets(a, criticality="VERY HIGH")) == ["db-01"]
    assert names(filter_assets(a, criticality="high")) == ["billing-portal"]          # exact, not substring
    assert names(filter_assets(a, q="BILL")) == ["billing-portal"]
    assert names(filter_assets(a, q="team:pay")) == ["billing-portal"]               # tags are searched too
    assert names(filter_assets(a, q="  ")) == names(a)
    assert names(filter_assets(a, status="active", type_="server")) == ["db-01"]
    assert filter_assets(a, status="paused", type_="server") == []


def test_default_sort_is_name_ignoring_case():
    items = [api_asset(name="Zeta", id=1), api_asset(name="alpha", id=2), api_asset(name="Beta", id=3)]
    assert names(sort_assets(items, None)) == ["alpha", "Beta", "Zeta"]


def test_sort_fields_and_direction_with_missing_dates_last():
    a = three_assets()                   # only billing-portal has last/next dates
    assert names(sort_assets(a, "-criticality_weight")) == ["db-01", "billing-portal", "old-site"]
    assert names(sort_assets(a, "last_scan_at"))[0] == "billing-portal"
    assert names(sort_assets(a, "-next_scan_at"))[0] == "billing-portal"
    assert names(sort_assets(a, "last_scan_at"))[-2:] in (["old-site", "db-01"], ["db-01", "old-site"])


def test_unknown_sort_field_is_a_validation_error_even_for_an_empty_list():
    for items in (three_assets(), []):
        with pytest.raises(ApiError) as e:
            sort_assets(items, "tags")
        assert e.value.code == "VALIDATION_ERROR"

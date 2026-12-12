import pytest

from aspm_api import errors
from aspm_api.contracts import load_error_registry
from aspm_api.errors import ApiError
from aspm_api.pagination import PageParams, paginate, parse_sort, sort_items, validate_page_params


@pytest.fixture(autouse=True)
def _registry(contracts_dir):
    errors.set_registry(load_error_registry(contracts_dir))


def test_defaults_and_offset():
    p = validate_page_params(1, 25)
    assert (p.page, p.page_size, p.offset) == (1, 25, 0)
    assert validate_page_params(3, 10).offset == 20


@pytest.mark.parametrize("page,size", [(0, 25), (-1, 25), (1, 0), (1, 201)])
def test_out_of_range_is_rejected_not_clamped(page, size):
    with pytest.raises(ApiError) as e:
        validate_page_params(page, size)
    assert e.value.code == "VALIDATION_ERROR" and e.value.status == 422
    assert e.value.details and "field" in e.value.details[0]


def test_max_page_size_is_allowed():
    assert validate_page_params(1, 200).page_size == 200


def test_sort_syntax():
    assert parse_sort("name", ["name"]) == ("name", False)
    assert parse_sort("-name", ["name"]) == ("name", True)
    assert parse_sort(None, ["name"]) == (None, False)
    assert parse_sort(None, ["name"], default="-name") == ("name", True)
    with pytest.raises(ApiError):
        parse_sort("secret_field", ["name"])
    with pytest.raises(ApiError):
        parse_sort("--name", ["name"])


def test_sort_keeps_missing_values_last_both_ways():
    items = [{"n": "b", "v": 2}, {"n": "x", "v": None}, {"n": "a", "v": 1}, {"n": "c", "v": 3}]
    keys = {"v": lambda i: i["v"]}
    assert [i["n"] for i in sort_items(items, keys, "v")] == ["a", "b", "c", "x"]
    assert [i["n"] for i in sort_items(items, keys, "-v")] == ["c", "b", "a", "x"]


def test_sort_is_stable():
    items = [{"n": 1, "g": "x"}, {"n": 2, "g": "x"}, {"n": 3, "g": "y"}]
    assert [i["n"] for i in sort_items(items, {"g": lambda i: i["g"]}, "g")] == [1, 2, 3]
    assert [i["n"] for i in sort_items(items, {"g": lambda i: i["g"]}, "-g")] == [3, 1, 2]


def test_paginate_slices_and_reports_total():
    data = list(range(53))
    page, total = paginate(data, PageParams(3, 20))
    assert page == list(range(40, 53)) and total == 53
    assert paginate(data, PageParams(9, 20)) == ([], 53)

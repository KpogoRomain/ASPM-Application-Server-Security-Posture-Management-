"""Cadence rule and the integration strip merge (pure)."""
import pytest

from aspm_api.services.integrations import INTEGRATION_ORDER, merge_health
from aspm_api.tests.factories import FakeReader, model, sample_health
from aspm_api.tests.openapi_check import assert_conforms
from aspm_api.validation import valid_cadence


@pytest.mark.parametrize("value", ["30m", "12h", "7d", "1d", "999999d", "90m"])
def test_valid_cadences(value):
    assert valid_cadence(value)


@pytest.mark.parametrize("value", ["", "0d", "07d", "12", "h", "1.5h", "-1d", "7 d", "7D", "7days", "weekly", "1000000d",
                                   "7d; rm -rf /", None, 7, ["7d"]])
def test_invalid_cadences(value):
    assert not valid_cadence(value)


def test_order_is_fixed_and_state_db_is_added_from_our_own_probe():
    items = [model("IntegrationHealth", sample_health(i)) for i in ("gvm", "defectdojo")]
    merged = merge_health(items, FakeReader())
    assert [m["id"] for m in merged] == ["defectdojo", "gvm", "state_db"]
    assert merged[-1]["detail"] == "state.db is readable"
    for m in merged:
        assert_conforms(m, "IntegrationHealth")


def test_wp4s_state_db_wins_over_ours():
    items = [model("IntegrationHealth", sample_health("state_db", "warn"))]
    merged = merge_health(items, FakeReader(state_error="the orchestrator state database was not found"))
    assert [(m["id"], m["status"]) for m in merged] == [("state_db", "warn")]


def test_nothing_from_wp4_still_gives_a_real_state_db_entry():
    merged = merge_health([], FakeReader(state_error="the orchestrator state database was not found"))
    assert [(m["id"], m["status"]) for m in merged] == [("state_db", "fail")]
    assert_conforms(merged[0], "IntegrationHealth")


def test_every_id_is_in_the_contract_enum():
    from aspm_api.tests.openapi_check import load_openapi
    enum = load_openapi()["components"]["schemas"]["IntegrationHealth"]["properties"]["id"]["enum"]
    assert list(INTEGRATION_ORDER) == enum

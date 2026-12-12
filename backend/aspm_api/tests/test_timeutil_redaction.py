import pytest

from aspm_api.redaction import MASK, redact_text
from aspm_api.timeutil import parse_time, to_z, to_z_lenient


def test_orchestrator_offset_becomes_z():
    assert to_z("2026-12-05T10:00:00+00:00") == "2026-12-05T10:00:00Z"


def test_naive_is_utc_and_other_offsets_are_converted():
    assert to_z("2026-12-05T10:00:00") == "2026-12-05T10:00:00Z"
    assert to_z("2026-12-05T10:00:00+01:00") == "2026-12-05T09:00:00Z"


def test_z_input_and_microseconds():
    assert to_z("2026-12-05T10:00:00Z") == "2026-12-05T10:00:00Z"
    assert to_z("2026-12-05T10:00:00.123456+00:00") == "2026-12-05T10:00:00Z"


def test_none_and_empty():
    assert to_z(None) is None and to_z("") is None
    assert parse_time(None) is None


def test_garbage_raises_but_lenient_returns_none():
    with pytest.raises(ValueError):
        to_z("yesterday")
    assert to_z_lenient("?") is None


def test_redact_key_value_and_bearer():
    out = redact_text("call failed: token=abcd1234efgh5678 and password: hunter2 Authorization: Bearer abc.def.ghi123")
    assert "abcd1234efgh5678" not in out and "hunter2" not in out and "abc.def.ghi123" not in out
    assert MASK in out


def test_redact_url_credentials_and_long_hex():
    out = redact_text("https://user:s3cret@dojo.example.com/api key " + "a" * 48)
    assert "s3cret" not in out and "a" * 48 not in out
    assert "dojo.example.com" in out            # the host stays useful


def test_redact_keeps_ordinary_text_and_truncates():
    assert redact_text("step 'scan' exited with code 2; see run.log") == "step 'scan' exited with code 2; see run.log"
    assert redact_text(None) is None
    assert len(redact_text("x" * 1000, 50)) == 50

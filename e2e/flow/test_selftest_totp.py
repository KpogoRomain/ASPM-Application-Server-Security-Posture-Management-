"""The suite's own helpers (no stack needed). RFC 6238 Appendix B test vectors, SHA-1, 8 digits, secret "12345678901234567890"."""
import base64

from totp import totp

SECRET = base64.b32encode(b"12345678901234567890").decode()


def test_rfc6238_vectors():
    for t, expected in ((59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"), (1234567890, "89005924"), (2000000000, "69279037")):
        assert totp(SECRET, at=t, digits=8) == expected


def test_six_digit_code_is_the_tail_of_the_eight_digit_one_and_padding_is_tolerated():
    assert totp(SECRET, at=59) == "287082"
    assert totp(SECRET.rstrip("="), at=59) == "287082" and totp(SECRET.lower(), at=59) == "287082"

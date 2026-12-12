"""Small input rules shared by request models and tests (standard library only)."""
from __future__ import annotations

import re

# "Cadence strings are a whole number then m, h or d; the server answers 422 otherwise" (CHANGELOG 1.2.4).
# Stricter than "digits": no zero, no leading zero, at most 6 digits.
_CADENCE = re.compile(r"^[1-9][0-9]{0,5}[mhd]$")


def valid_cadence(value: str) -> bool:
    return isinstance(value, str) and bool(_CADENCE.match(value))

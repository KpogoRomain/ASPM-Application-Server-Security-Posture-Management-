"""Redaction filter: nothing secret may leave the server (CONTRACTS-001 section 1 and 6.4).

Two layers: (1) every known secret VALUE (credentials file + secret-looking environment variables of the
API process, also in URL-encoded and base64 form) and (2) token patterns. Used for scan error text and
for log chunks. Values shorter than 6 characters are not masked (it would corrupt ordinary text).
"""
from __future__ import annotations

import base64
import re
from typing import Callable, Iterable, Union
from urllib.parse import quote, quote_plus

MASK = "***"
MIN_SECRET_LEN = 6

_PATTERNS = [
    (re.compile(r"(?i)(authorization\s*[:=]\s*)(?:bearer|basic|token)?\s*[^\s,;\"']+"), r"\1" + MASK),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}"), "Bearer " + MASK),
    (re.compile(r"(?i)\b(token|password|passwd|secret|api[_-]?key|apikey|access[_-]?key)\b(\s*[:=]\s*)[^\s,;\"']+"),
     r"\1\2" + MASK),
    (re.compile(r"(?i)([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@"), r"\1" + MASK + "@"),
    (re.compile(r"\beyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]{5,}"), MASK),                 # JWT
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}"), MASK),            # GitHub
    (re.compile(r"\bglpat-[A-Za-z0-9_-]{16,}"), MASK),                            # GitLab
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"), MASK),                        # Slack
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), MASK),                                  # AWS key id
]

Source = Union[Iterable[str], Callable[[], Iterable[str]]]


class Redactor:
    """`secret_values` is an iterable, or a callable returning one (called every time, so rotated secrets apply)."""

    def __init__(self, secret_values: Source = ()):
        self._source = secret_values

    def _values(self) -> list[str]:
        src = self._source() if callable(self._source) else self._source
        out: set[str] = set()
        for v in src or ():
            if not v or len(v) < MIN_SECRET_LEN:
                continue
            out.update({v, quote(v, safe=""), quote_plus(v), base64.b64encode(v.encode()).decode()})
        return sorted(out, key=len, reverse=True)

    def __call__(self, text):
        if not text:
            return text
        out = str(text)
        for v in self._values():
            out = out.replace(v, MASK)
        for rx, repl in _PATTERNS:
            out = rx.sub(repl, out)
        return out

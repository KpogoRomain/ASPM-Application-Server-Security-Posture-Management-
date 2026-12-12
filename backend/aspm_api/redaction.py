"""Best-effort scrubbing of free text before it leaves the server.

Rule (CONTRACTS-001 section 1): secrets never appear in a response, log line or event.
The real defence is that the API never loads secrets. This filter is the second line, for text that
comes from outside (run.error written by the orchestrator, upstream messages).
WP5's log redaction (known secret values) is separate and stricter.
"""
from __future__ import annotations

import re

MASK = "***"

_PATTERNS = [
    # Authorization headers and bearer tokens
    (re.compile(r"(?i)\b(authorization\s*[:=]\s*)(bearer|token|basic)?\s*[^\s,;\"']+"), r"\1" + MASK),
    (re.compile(r"(?i)\b(bearer|token)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 " + MASK),
    # key=value / key: value for sensitive names
    (re.compile(r"(?i)\b([A-Za-z0-9_.-]*(?:password|passwd|secret|api[_-]?key|apikey|token|credential)"
                r"[A-Za-z0-9_.-]*)(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;&\"']+)"), r"\1\2" + MASK),
    # credentials inside URLs  scheme://user:pass@host
    (re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@"), r"\1\2:" + MASK + "@"),
    # well-known token shapes
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), MASK),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), MASK),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), MASK),   # JWT
    (re.compile(r"\b[A-Fa-f0-9]{40,}\b"), MASK),                                           # long hex keys
]


def redact_text(text: str | None, max_len: int | None = None) -> str | None:
    """Mask token-like content; optionally cut to max_len. None stays None."""
    if text is None:
        return None
    out = str(text)
    for pattern, repl in _PATTERNS:
        out = pattern.sub(repl, out)
    if max_len is not None and len(out) > max_len:
        out = out[: max_len - 1] + "\u2026"
    return out

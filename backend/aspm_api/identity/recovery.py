"""Single-use recovery codes. Only keyed hashes are stored; the plaintext is shown once."""
from __future__ import annotations

import hashlib
import hmac
import secrets

from .settings import get_settings

_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"     # no 0/O/1/I
_GROUP, _GROUPS = 5, 2


def generate_code() -> str:
    raw = "".join(secrets.choice(_ALPHABET) for _ in range(_GROUP * _GROUPS))
    return "-".join(raw[i:i + _GROUP] for i in range(0, len(raw), _GROUP))


def normalize(code: str) -> str:
    return "".join(ch for ch in (code or "").upper() if ch.isalnum())


def hash_code(code: str) -> str:
    key = get_settings().secret_key.encode()
    return hmac.new(key, normalize(code).encode(), hashlib.sha256).hexdigest()


def looks_valid(code: str) -> bool:
    n = normalize(code)
    return len(n) == _GROUP * _GROUPS and all(c in _ALPHABET for c in n)

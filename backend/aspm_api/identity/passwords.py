"""Argon2id password hashing and the password policy. Nothing here logs or returns a password."""
from __future__ import annotations

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from .settings import get_settings

_COMMON = frozenset({
    "password1234", "123456789012", "qwertyuiop12", "administrator", "changeme1234",
    "letmein12345", "welcome12345", "passwordpassword", "iloveyou1234"})

_hasher_cache: dict[tuple, PasswordHasher] = {}
_dummy_cache: dict[tuple, str] = {}


def _params() -> tuple:
    s = get_settings()
    return (s.argon2_time_cost, s.argon2_memory_kib, s.argon2_parallelism)


def get_hasher() -> PasswordHasher:
    p = _params()
    if p not in _hasher_cache:
        _hasher_cache[p] = PasswordHasher(time_cost=p[0], memory_cost=p[1], parallelism=p[2], type=Type.ID)
    return _hasher_cache[p]


def hash_password(password: str) -> str:
    return get_hasher().hash(password)


def verify_password(stored_hash: str, password: str) -> bool:
    try:
        return get_hasher().verify(stored_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(stored_hash: str) -> bool:
    try:
        return get_hasher().check_needs_rehash(stored_hash)
    except InvalidHashError:
        return True


def dummy_verify(password: str) -> None:
    """Spend the same time as a real check when the account does not exist (no user enumeration)."""
    p = _params()
    if p not in _dummy_cache:
        _dummy_cache[p] = get_hasher().hash("not-a-real-password-for-timing-only")
    verify_password(_dummy_cache[p], password)


def policy_problems(password: str, username: str | None = None) -> list[str]:
    """Reasons a new password is refused. Reasons never contain the password itself."""
    s = get_settings()
    problems: list[str] = []
    if len(password) < s.password_min_length:
        problems.append(f"must be at least {s.password_min_length} characters")
    if len(password) > 128:
        problems.append("must be at most 128 characters")
    if username and password.lower() == username.lower():
        problems.append("must not equal the username")
    if password.lower() in _COMMON or len(set(password)) < 5:
        problems.append("is too easy to guess")
    return problems

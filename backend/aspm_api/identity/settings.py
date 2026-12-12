"""Identity settings, read from the server environment. Secrets never appear in repr()/logs."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Optional

from cryptography.fernet import Fernet


class SettingsError(RuntimeError):
    pass


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    if raw.lower() in ("1", "true", "yes", "on"):
        return True
    if raw.lower() in ("0", "false", "no", "off"):
        return False
    raise SettingsError(f"{name} must be true or false")


def _int(name: str, default: int, minimum: int = 1) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise SettingsError(f"{name} must be an integer") from exc
    if value < minimum:
        raise SettingsError(f"{name} must be >= {minimum}")
    return value


@dataclass(frozen=True)
class IdentitySettings:
    database_url: str = field(repr=False)
    secret_key: str = field(repr=False)                 # HMAC key for recovery-code hashes
    totp_keys: tuple[str, ...] = field(repr=False)      # Fernet keys; the first one encrypts
    session_idle_seconds: int = 30 * 60                 # CONTRACTS-001 section 2 defaults
    session_absolute_seconds: int = 12 * 3600
    preauth_seconds: int = 10 * 60
    session_touch_seconds: int = 30
    cookie_secure: bool = True
    mfa_required: bool = True                           # [ASSUMPTION] MFA is mandatory in v1
    trusted_proxies: tuple[str, ...] = ()
    argon2_time_cost: int = 3
    argon2_memory_kib: int = 65536
    argon2_parallelism: int = 4
    password_min_length: int = 12
    lockout_threshold: int = 5                          # openapi Settings.lockout_threshold
    lockout_ip_threshold: int = 20
    lockout_minutes: int = 15                           # openapi Settings.lockout_minutes
    lockout_window_seconds: int = 3600
    totp_issuer: str = "ASPM"
    recovery_code_count: int = 10
    bootstrap_require_token: bool = True                # CHANGELOG 1.2.1: required by default
    bootstrap_token_ttl_seconds: int = 3600
    data_dir: str = "data"                              # holds data/bootstrap-token (mode 0600)
    audit_retention_days: int = 365                     # openapi Settings.audit_retention_days (90..3650)

    def __post_init__(self) -> None:
        if self.lockout_threshold < 1 or self.lockout_minutes < 1 or self.password_min_length < 8:
            raise SettingsError("lockout_threshold and lockout_minutes must be >= 1, password_min_length >= 8")
        if len(self.secret_key) < 32:
            raise SettingsError("ASPM_SECRET_KEY must be at least 32 characters")
        if not self.totp_keys:
            raise SettingsError("ASPM_TOTP_ENCRYPTION_KEYS needs at least one Fernet key")
        for key in self.totp_keys:
            try:
                Fernet(key.encode())
            except Exception as exc:  # noqa: BLE001 - never echo the key
                raise SettingsError("ASPM_TOTP_ENCRYPTION_KEYS holds an invalid Fernet key") from exc

    @classmethod
    def from_env(cls) -> "IdentitySettings":
        url = os.environ.get("ASPM_IDENTITY_DB_URL", "")
        if not url:
            raise SettingsError("ASPM_IDENTITY_DB_URL is not set")
        keys = tuple(k.strip() for k in os.environ.get("ASPM_TOTP_ENCRYPTION_KEYS", "").split(",") if k.strip())
        proxies = tuple(p.strip() for p in os.environ.get("ASPM_TRUSTED_PROXIES", "").split(",") if p.strip())
        return cls(
            database_url=url, secret_key=os.environ.get("ASPM_SECRET_KEY", ""), totp_keys=keys,
            session_idle_seconds=_int("ASPM_SESSION_IDLE_MINUTES", 30) * 60,
            session_absolute_seconds=_int("ASPM_SESSION_ABSOLUTE_HOURS", 12) * 3600,
            cookie_secure=_bool("ASPM_COOKIE_SECURE", True),
            mfa_required=_bool("ASPM_MFA_REQUIRED", True),
            bootstrap_require_token=_bool("ASPM_BOOTSTRAP_REQUIRE_TOKEN", True),
            data_dir=os.environ.get("ASPM_DATA_DIR", "data"),
            argon2_time_cost=_int("ASPM_ARGON2_TIME_COST", 3),
            argon2_memory_kib=_int("ASPM_ARGON2_MEMORY_KIB", 65536, minimum=8),
            argon2_parallelism=_int("ASPM_ARGON2_PARALLELISM", 4),
            trusted_proxies=proxies)


_settings: Optional[IdentitySettings] = None


def get_settings() -> IdentitySettings:
    global _settings
    if _settings is None:
        _settings = IdentitySettings.from_env()
    return _settings


def set_settings(settings: Optional[IdentitySettings]) -> None:
    """Install explicit settings (tests, app factory). None clears them."""
    global _settings
    _settings = settings
    from . import runtime_settings
    runtime_settings.forget_refresh()

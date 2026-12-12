"""Request and response bodies of the auth and setup routes. They mirror openapi.yaml 1.2.1 exactly
(Me, StateData, LoginRequest, MfaVerifyRequest, MfaEnrollStart, RecoveryCodes, Session, BootstrapRequest,
PasswordChangeRequest). Unknown request fields are refused (additionalProperties: false)."""
from __future__ import annotations

from datetime import datetime
from typing import Literal, Optional

from pydantic import (BaseModel, ConfigDict, Field, StrictBool, StrictInt, model_serializer, model_validator)

State = Literal["authenticated", "mfa_required", "mfa_enrollment_required", "password_change_required"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LoginRequest(_Strict):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=1024)


class MfaVerifyRequest(_Strict):
    code: Optional[str] = Field(default=None, pattern=r"^[0-9]{6}$")
    recovery_code: Optional[str] = Field(default=None, min_length=1, max_length=64)

    @model_validator(mode="after")
    def _exactly_one(self):
        if (self.code is None) == (self.recovery_code is None):
            raise ValueError("send exactly one of 'code' or 'recovery_code'")
        return self


class MfaEnrollConfirmRequest(_Strict):
    code: str = Field(pattern=r"^[0-9]{6}$")


class PasswordChangeRequest(_Strict):
    current_password: str = Field(min_length=1, max_length=1024)
    new_password: str = Field(min_length=1, max_length=1024)


class BootstrapRequest(_Strict):
    setup_token: Optional[str] = Field(default=None, max_length=256)
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=1024)
    display_name: Optional[str] = Field(default=None, max_length=128)


class StateData(_Strict):
    state: State


class Me(_Strict):
    id: str
    username: str
    display_name: str
    active: bool
    mfa_enabled: bool
    roles: list[str]
    permissions: list[str]
    state: State
    session_expires_at: Optional[datetime]


class MfaEnrollStart(_Strict):
    otpauth_uri: str
    secret_b32: str
    qr_svg: str


class RecoveryCodes(_Strict):
    recovery_codes: list[str]


class SessionOut(_Strict):
    id: str
    created_at: datetime
    last_seen_at: datetime
    expires_at: datetime
    user_agent: Optional[str]
    source_ip: Optional[str]
    current: bool


# ----------------------------------------------------------------------------- admin: users, roles, settings, audit

class UserOut(_Strict):
    id: str
    username: str
    display_name: str
    active: bool
    mfa_enabled: bool
    roles: list[str]
    created_at: datetime
    last_login_at: Optional[datetime]


class UserCreate(_Strict):
    username: str = Field(min_length=1, max_length=128)
    display_name: str = Field(min_length=1, max_length=128)
    initial_password: str = Field(min_length=1, max_length=1024)
    roles: list[str] = Field(max_length=50)


class UserUpdate(_Strict):
    display_name: Optional[str] = Field(default=None, min_length=1, max_length=128)
    active: Optional[bool] = None
    roles: Optional[list[str]] = Field(default=None, max_length=50)

    @model_validator(mode="after")
    def _no_nulls(self):
        for name in self.model_fields_set:
            if getattr(self, name) is None:
                raise ValueError(f"{name} cannot be null")
        return self


class RoleOut(_Strict):
    id: str
    name: str
    description: str
    permissions: list[str]
    system: bool


class RoleWrite(_Strict):
    name: str = Field(min_length=1, max_length=64)
    description: Optional[str] = Field(default=None, max_length=255)
    permissions: list[str] = Field(max_length=200)


class PermissionOut(_Strict):
    id: str
    status: Literal["active", "reserved"]
    note: Optional[str] = None

    @model_serializer(mode="wrap")
    def _omit_missing_note(self, handler):
        d = handler(self)
        if d.get("note") is None:
            d.pop("note", None)                      # openapi: note is a string when present, never null
        return d


class AuditEventOut(_Strict):
    id: str
    occurred_at: datetime
    actor_id: Optional[str]
    actor_username: Optional[str]
    action: str
    resource_type: str
    resource_id: Optional[str]
    outcome: Literal["success", "failure", "denied"]
    request_id: str
    source_ip: Optional[str]
    metadata: dict


class SettingsOut(_Strict):
    session_idle_minutes: int
    session_absolute_hours: int
    mfa_required: bool
    password_min_length: int
    lockout_threshold: int
    lockout_minutes: int
    audit_retention_days: int


class SettingsUpdate(_Strict):
    session_idle_minutes: Optional[StrictInt] = None
    session_absolute_hours: Optional[StrictInt] = None
    mfa_required: Optional[StrictBool] = None
    password_min_length: Optional[StrictInt] = None
    lockout_threshold: Optional[StrictInt] = None
    lockout_minutes: Optional[StrictInt] = None
    audit_retention_days: Optional[StrictInt] = None

    @model_validator(mode="after")
    def _no_nulls(self):
        for name in self.model_fields_set:
            if getattr(self, name) is None:
                raise ValueError(f"{name} cannot be null")
        return self

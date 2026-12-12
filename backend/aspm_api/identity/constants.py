from __future__ import annotations

from enum import Enum


class SessionState(str, Enum):
    """The login state machine (CONTRACTS-001 section 2). Only AUTHENTICATED may call the API."""
    AUTHENTICATED = "authenticated"
    MFA_REQUIRED = "mfa_required"
    MFA_ENROLLMENT_REQUIRED = "mfa_enrollment_required"
    PASSWORD_CHANGE_REQUIRED = "password_change_required"


SESSION_COOKIE = "aspm_session"
CSRF_COOKIE = "aspm_csrf"
CSRF_HEADER = "X-CSRF-Token"
UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

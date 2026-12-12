"""WP3 security package. IF-1 import path (CHANGELOG 1.1.1 item 5):

    from aspm_api.security import current_user, require_permission, audit_record

Implementation lives in deps.py and audit.py. This module has no router: WP1 mounts only
aspm_api.identity (and aspm_api.scans).
"""
from .audit import audit_record
from .deps import CurrentUser, current_user, require_permission

__all__ = ["CurrentUser", "audit_record", "current_user", "require_permission"]

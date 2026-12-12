"""Audit action names used by WP3, in one place.

CONTRACTS-001 5.9 fixes the pattern '<domain>.<verb>' and lists examples. Names marked
PROPOSED were not in that example list; CR-WP3-1 approved them (CHANGELOG 1.2.1).
"""
AUTH_LOGIN = "auth.login"                    # contract example
AUTH_MFA_VERIFY = "auth.mfa.verify"          # contract example
AUTH_MFA_RESET = "auth.mfa.reset"            # contract example
AUTH_SESSION_REVOKE = "auth.session.revoke"  # contract example
AUTH_LOGOUT = "auth.logout"                  # approved CR-WP3-1
AUTH_MFA_ENROLL = "auth.mfa.enroll"          # approved CR-WP3-1
AUTH_PASSWORD_CHANGE = "auth.password.change"  # approved CR-WP3-1
AUTH_CSRF = "auth.csrf"                      # approved CR-WP3-1 (CSRF failures)
AUTHZ_CHECK = "authz.check"                  # approved CR-WP3-1 (denied permission checks)
USER_CREATE = "user.create"                  # contract example (also used for the bootstrap administrator)
USER_UPDATE = "user.update"                  # contract example
USER_DISABLE = "user.disable"                # contract example
ROLE_UPDATE = "role.update"                  # contract example (also used for role creation: metadata.operation)
AUDIT_READ = "audit.read"                    # contract example
SETTINGS_UPDATE = "settings.update"          # contract example
AUDIT_PURGE = "audit.purge"                  # approved (CHANGELOG 1.2.4): written by the owner-role purge command

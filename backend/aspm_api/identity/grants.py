"""PostgreSQL privileges for the application role (CONTRACTS-001 section 10).

The application connects as a role that is NOT the table owner:
  * audit_events: SELECT and INSERT only (no UPDATE, DELETE, TRUNCATE).
  * every other identity table: SELECT, INSERT, UPDATE, DELETE.
Name of the role: ASPM_DB_APP_ROLE (default 'aspm_app'). Creating the role is a DBA step
(identity/sql/create_app_role.sql) so that no password passes through code or chat. The
migration applies these grants if the role already exists; run
`python -m aspm_api.identity.migrate grants` after creating the role later.
"""
from __future__ import annotations

import os
import re

from sqlalchemy import text
from sqlalchemy.engine import Connection

_ROLE_RE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
MUTABLE_TABLES = ("users", "roles", "role_permissions", "user_roles", "sessions", "mfa_secrets",
                  "recovery_codes", "login_attempts", "scan_request_links", "command_runs",
                  "identity_settings", "system_flags")


def app_role_name() -> str:
    role = os.environ.get("ASPM_DB_APP_ROLE", "aspm_app")
    if not _ROLE_RE.match(role):
        raise ValueError("ASPM_DB_APP_ROLE must match [a-z_][a-z0-9_]* (max 63 characters)")
    return role


def grant_statements(role: str) -> list[str]:
    if not _ROLE_RE.match(role):
        raise ValueError("invalid role name")
    stmts = [f'REVOKE ALL ON TABLE audit_events FROM "{role}"',
             f'GRANT SELECT, INSERT ON TABLE audit_events TO "{role}"']
    for table in MUTABLE_TABLES:
        stmts.append(f'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {table} TO "{role}"')
    return stmts


def apply_app_role_grants(conn: Connection, role: str | None = None) -> bool:
    """Apply the grants. Returns False when not on PostgreSQL or the role does not exist."""
    if conn.dialect.name != "postgresql":
        return False
    role = role or app_role_name()
    exists = conn.execute(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": role}).scalar()
    if not exists:
        return False
    conn.execute(text("REVOKE ALL ON TABLE audit_events FROM PUBLIC"))
    for stmt in grant_statements(role):
        table = stmt.split(" TABLE ")[1].split(" ")[0]
        # Migrations run this at several revisions: grant only on tables that exist at that point.
        if conn.execute(text("SELECT to_regclass(:t)"), {"t": table}).scalar() is not None:
            conn.execute(text(stmt))
    return True

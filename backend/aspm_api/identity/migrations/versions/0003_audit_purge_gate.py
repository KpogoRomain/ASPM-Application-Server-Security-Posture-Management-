"""audit purge gate (WP3 step C fixes, CHANGELOG 1.2.4)

audit_events stays append-only for the application and for everybody who does not go through the purge command.
The only deletion the database allows is the one made by `python -m aspm_api.identity.audit_purge`:

PostgreSQL  a DELETE passes the trigger only when ALL hold: the caller is the table owner; the transaction has set
            aspm.audit_purge = 'on' and aspm.audit_purge_cutoff; the row is older than that cutoff; and the cutoff is
            at least 90 days in the past (the minimum retention of the contract). UPDATE and TRUNCATE never pass.
            The application role has no DELETE privilege at all (grants.py), so it cannot use this path.
SQLite      (development) a DELETE passes only while a row 'audit_purge_cutoff' exists in system_flags and the audit
            row is older than its value. SQLite has no roles, so this is a guard against accidents, not an access control.

Revision ID: 0003
Revises: 0002
"""
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None

_PG_STRICT = """
CREATE OR REPLACE FUNCTION aspm_audit_events_immutable() RETURNS trigger LANGUAGE plpgsql AS $fn$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only';
END $fn$"""

_PG_GATED = """
CREATE OR REPLACE FUNCTION aspm_audit_events_immutable() RETURNS trigger LANGUAGE plpgsql AS $fn$
DECLARE
    cutoff timestamptz;
    owner_name text;
BEGIN
    IF TG_OP = 'DELETE' AND current_setting('aspm.audit_purge', true) = 'on' THEN
        SELECT tableowner INTO owner_name FROM pg_tables
         WHERE schemaname = TG_TABLE_SCHEMA AND tablename = TG_TABLE_NAME;
        cutoff := nullif(current_setting('aspm.audit_purge_cutoff', true), '')::timestamptz;
        IF owner_name = current_user AND cutoff IS NOT NULL
           AND cutoff <= now() - interval '90 days' AND OLD.occurred_at < cutoff THEN
            RETURN OLD;
        END IF;
    END IF;
    RAISE EXCEPTION 'audit_events is append-only';
END $fn$"""


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute(_PG_GATED)
    elif bind.dialect.name == "sqlite":
        op.execute("DROP TRIGGER IF EXISTS audit_events_no_delete")
        op.execute("CREATE TRIGGER audit_events_no_delete BEFORE DELETE ON audit_events "
                   "WHEN NOT EXISTS (SELECT 1 FROM system_flags WHERE key = 'audit_purge_cutoff' "
                   "AND OLD.occurred_at < value) "
                   "BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END")


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute(_PG_STRICT)
    elif bind.dialect.name == "sqlite":
        op.execute("DROP TRIGGER IF EXISTS audit_events_no_delete")
        op.execute("CREATE TRIGGER audit_events_no_delete BEFORE DELETE ON audit_events "
                   "BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END")

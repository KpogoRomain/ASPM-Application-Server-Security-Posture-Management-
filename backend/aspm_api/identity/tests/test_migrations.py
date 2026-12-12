import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import create_engine, inspect

from aspm_api.identity import migrate
from aspm_api.identity.db import Base

TABLES = {"users", "roles", "role_permissions", "user_roles", "sessions", "mfa_secrets", "recovery_codes",
          "login_attempts", "audit_events", "scan_request_links", "command_runs", "identity_settings", "system_flags"}


def test_upgrade_creates_every_contract_table(db_url):
    migrate.upgrade(db_url)
    eng = create_engine(db_url)
    names = set(inspect(eng).get_table_names())
    assert TABLES <= names and "alembic_version_identity" in names
    eng.dispose()


def test_upgrade_is_idempotent(db_url):
    migrate.upgrade(db_url)
    migrate.upgrade(db_url)                                    # second run: nothing to do, no error


def test_models_and_migration_agree(db_url):
    migrate.upgrade(db_url)
    eng = create_engine(db_url)
    with eng.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn, opts={"version_table": "alembic_version_identity"}),
                                Base.metadata)
    eng.dispose()
    assert diff == [], diff


def test_downgrade_removes_everything(db_url):
    migrate.upgrade(db_url)
    migrate.downgrade(db_url)
    eng = create_engine(db_url)
    assert not (TABLES & set(inspect(eng).get_table_names()))
    eng.dispose()
    migrate.upgrade(db_url)                                    # and it can come back


def test_step_c_migration_can_be_applied_in_two_stages(db_url):
    migrate.upgrade(db_url, "0001")
    eng = create_engine(db_url)
    assert "identity_settings" not in set(inspect(eng).get_table_names())
    migrate.upgrade(db_url)
    insp = inspect(eng)
    assert {"identity_settings", "system_flags"} <= set(insp.get_table_names())
    assert "summarized_at" in {c["name"] for c in insp.get_columns("login_attempts")}
    eng.dispose()

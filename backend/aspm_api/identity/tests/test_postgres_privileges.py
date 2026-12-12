"""PostgreSQL only: the application role is INSERT+SELECT on audit_events (CONTRACTS-001 section 10)."""
import os
import uuid

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError, ProgrammingError

from aspm_api.identity import grants, migrate

PG_URL = os.environ.get("ASPM_TEST_POSTGRES_URL")
pytestmark = pytest.mark.skipif(not PG_URL, reason="ASPM_TEST_POSTGRES_URL not set")


@pytest.fixture
def pg_schema_and_role():
    suffix = uuid.uuid4().hex[:8]
    schema, role = f"p_{suffix}", f"aspm_app_{suffix}"
    admin = create_engine(PG_URL, isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.execute(text(f'CREATE SCHEMA "{schema}"'))
        c.execute(text(f"CREATE ROLE \"{role}\" LOGIN PASSWORD 'pw-{suffix}' NOSUPERUSER"))
        c.execute(text(f'GRANT USAGE ON SCHEMA "{schema}" TO "{role}"'))
    owner_url = make_url(PG_URL).update_query_pairs([("options", f"-csearch_path={schema}")])
    app_url = owner_url.set(username=role, password=f"pw-{suffix}")
    try:
        yield owner_url.render_as_string(hide_password=False), app_url.render_as_string(hide_password=False), role
    finally:
        with admin.connect() as c:
            c.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
            c.execute(text(f'DROP OWNED BY "{role}"'))
            c.execute(text(f'DROP ROLE "{role}"'))
        admin.dispose()


def test_app_role_can_insert_and_select_but_not_change_or_remove_audit_rows(pg_schema_and_role, monkeypatch):
    owner_url, app_url, role = pg_schema_and_role
    monkeypatch.setenv("ASPM_DB_APP_ROLE", role)
    migrate.upgrade(owner_url)                                  # the role exists, so the migration grants
    app = create_engine(app_url)
    ins = text("INSERT INTO audit_events (id, occurred_at, action, resource_type, outcome) "
               "VALUES (:i, now(), 'auth.login', 'user', 'success')")
    with app.begin() as c:
        c.execute(ins, {"i": "a1"})
        assert c.execute(text("SELECT count(*) FROM audit_events")).scalar() == 1
    for sql in ("UPDATE audit_events SET outcome = 'failure'", "DELETE FROM audit_events", "TRUNCATE audit_events"):
        with pytest.raises(ProgrammingError, match="permission denied"):
            with app.begin() as c:
                c.execute(text(sql))
    with pytest.raises(ProgrammingError, match="permission denied|must be owner"):
        with app.begin() as c:
            c.execute(text("DROP TABLE audit_events"))
    with app.begin() as c:                                      # other identity tables stay writable
        c.execute(text("INSERT INTO roles (id, name, description, is_system, created_at, updated_at) "
                       "VALUES ('r1', 'x', '', false, now(), now())"))
        c.execute(text("UPDATE roles SET description = 'y' WHERE id = 'r1'"))
    app.dispose()


def test_even_the_table_owner_is_stopped_by_the_trigger(pg_schema_and_role):
    owner_url, _, _ = pg_schema_and_role
    migrate.upgrade(owner_url)
    owner = create_engine(owner_url)
    with owner.begin() as c:
        c.execute(text("INSERT INTO audit_events (id, occurred_at, action, resource_type, outcome) "
                       "VALUES ('a1', now(), 'auth.login', 'user', 'success')"))
    for sql in ("UPDATE audit_events SET outcome = 'failure'", "DELETE FROM audit_events", "TRUNCATE audit_events"):
        with pytest.raises(DBAPIError, match="append-only"):
            with owner.begin() as c:
                c.execute(text(sql))
    owner.dispose()


def test_grants_command_after_role_creation(pg_schema_and_role, monkeypatch):
    owner_url, app_url, role = pg_schema_and_role
    migrate.upgrade(owner_url)                                  # role exists already here; apply again explicitly
    monkeypatch.setenv("ASPM_DB_APP_ROLE", role)
    owner = create_engine(owner_url)
    with owner.begin() as c:
        assert grants.apply_app_role_grants(c) is True
        assert grants.apply_app_role_grants(c, "no_such_role_zz") is False
    owner.dispose()


def test_role_name_is_validated(monkeypatch):
    monkeypatch.setenv("ASPM_DB_APP_ROLE", 'x"; DROP TABLE users; --')
    with pytest.raises(ValueError):
        grants.app_role_name()
    with pytest.raises(ValueError):
        grants.grant_statements("Bad Role")


def test_a_fresh_install_with_the_role_already_present_migrates_through_every_revision(pg_schema_and_role, monkeypatch):
    """Regression: revision 0001 must not try to grant on tables that only revision 0002 creates."""
    owner_url, app_url, role = pg_schema_and_role
    monkeypatch.setenv("ASPM_DB_APP_ROLE", role)
    migrate.upgrade(owner_url, "0001")
    migrate.upgrade(owner_url)
    app = create_engine(app_url)
    with app.begin() as c:
        c.execute(text("INSERT INTO identity_settings (key, value, updated_at) VALUES ('lockout_minutes', '5', now())"))
        c.execute(text("INSERT INTO system_flags (key, value, created_at) VALUES ('bootstrap_done', '1', now())"))
        c.execute(text("UPDATE identity_settings SET value = '6' WHERE key = 'lockout_minutes'"))
    with pytest.raises(ProgrammingError, match="permission denied|must be owner"):
        with app.begin() as c:
            c.execute(text("DROP TABLE system_flags"))
    app.dispose()


# ---------------------------------------------------------------- the purge gate (migration 0003)

INSERT_OLD = ("INSERT INTO audit_events (id, occurred_at, action, resource_type, outcome) "
              "VALUES (:i, now() - make_interval(days => :d), 'auth.login', 'user', 'success')")
GATE = "SELECT set_config('aspm.audit_purge', 'on', true), set_config('aspm.audit_purge_cutoff', :c, true)"


def _two_rows(owner):
    with owner.begin() as c:
        c.execute(text(INSERT_OLD), {"i": "old", "d": 400})
        c.execute(text(INSERT_OLD), {"i": "young", "d": 5})


def test_gate_owner_may_delete_only_old_rows_inside_the_gate(pg_schema_and_role):
    owner_url, _, _ = pg_schema_and_role
    migrate.upgrade(owner_url)
    owner = create_engine(owner_url)
    _two_rows(owner)
    cutoff = "now() - interval '365 days'"
    with owner.begin() as c:
        cut = c.execute(text(f"SELECT ({cutoff})::text")).scalar()
        c.execute(text(GATE), {"c": cut})
        assert c.execute(text("DELETE FROM audit_events WHERE id = 'old'")).rowcount == 1
    with owner.connect() as c:
        assert c.execute(text("SELECT id FROM audit_events")).scalars().all() == ["young"]
    owner.dispose()


def test_gate_the_flag_alone_is_not_enough(pg_schema_and_role):
    owner_url, _, _ = pg_schema_and_role
    migrate.upgrade(owner_url)
    owner = create_engine(owner_url)
    _two_rows(owner)
    for label, setup in {
        "flag without cutoff": "SELECT set_config('aspm.audit_purge', 'on', true)",
        "cutoff without flag": "SELECT set_config('aspm.audit_purge_cutoff', (now() - interval '365 days')::text, true)",
        "flag off": "SELECT set_config('aspm.audit_purge', 'off', true), set_config('aspm.audit_purge_cutoff', (now() - interval '365 days')::text, true)",
    }.items():
        with pytest.raises(DBAPIError, match="append-only"):
            with owner.begin() as c:
                c.execute(text(setup))
                c.execute(text("DELETE FROM audit_events WHERE id = 'old'"))
    owner.dispose()


def test_gate_a_cutoff_younger_than_90_days_is_refused(pg_schema_and_role):
    owner_url, _, _ = pg_schema_and_role
    migrate.upgrade(owner_url)
    owner = create_engine(owner_url)
    _two_rows(owner)
    for days in (0, 1, 30, 89):
        with pytest.raises(DBAPIError, match="append-only"):
            with owner.begin() as c:
                c.execute(text(GATE), {"c": f"now() - interval '{days} days'"} if False else
                          {"c": c.execute(text(f"SELECT (now() - interval '{days} days')::text")).scalar()})
                c.execute(text("DELETE FROM audit_events"))
    with owner.connect() as c:
        assert c.execute(text("SELECT count(*) FROM audit_events")).scalar() == 2
    owner.dispose()


def test_gate_a_row_newer_than_the_cutoff_survives_even_with_a_valid_gate(pg_schema_and_role):
    owner_url, _, _ = pg_schema_and_role
    migrate.upgrade(owner_url)
    owner = create_engine(owner_url)
    _two_rows(owner)
    with pytest.raises(DBAPIError, match="append-only"):
        with owner.begin() as c:
            cut = c.execute(text("SELECT (now() - interval '365 days')::text")).scalar()
            c.execute(text(GATE), {"c": cut})
            c.execute(text("DELETE FROM audit_events WHERE id = 'young'"))
    owner.dispose()


def test_gate_update_and_truncate_never_pass(pg_schema_and_role):
    owner_url, _, _ = pg_schema_and_role
    migrate.upgrade(owner_url)
    owner = create_engine(owner_url)
    _two_rows(owner)
    for sql in ("UPDATE audit_events SET outcome = 'failure' WHERE id = 'old'", "TRUNCATE audit_events"):
        with pytest.raises(DBAPIError, match="append-only"):
            with owner.begin() as c:
                cut = c.execute(text("SELECT (now() - interval '365 days')::text")).scalar()
                c.execute(text(GATE), {"c": cut})
                c.execute(text(sql))
    owner.dispose()


def test_gate_the_application_role_cannot_use_it(pg_schema_and_role, monkeypatch):
    owner_url, app_url, role = pg_schema_and_role
    monkeypatch.setenv("ASPM_DB_APP_ROLE", role)
    migrate.upgrade(owner_url)
    owner, app = create_engine(owner_url), create_engine(app_url)
    _two_rows(owner)
    with pytest.raises(ProgrammingError, match="permission denied"):
        with app.begin() as c:                                  # it can set the flag, but it has no DELETE privilege
            cut = c.execute(text("SELECT (now() - interval '365 days')::text")).scalar()
            c.execute(text(GATE), {"c": cut})
            c.execute(text("DELETE FROM audit_events WHERE id = 'old'"))
    with owner.connect() as c:
        assert c.execute(text("SELECT count(*) FROM audit_events")).scalar() == 2
    owner.dispose(), app.dispose()


def test_gate_downgrade_restores_the_strict_trigger(pg_schema_and_role):
    owner_url, _, _ = pg_schema_and_role
    migrate.upgrade(owner_url)
    migrate.downgrade(owner_url, "0002")
    owner = create_engine(owner_url)
    _two_rows(owner)
    with pytest.raises(DBAPIError, match="append-only"):
        with owner.begin() as c:
            cut = c.execute(text("SELECT (now() - interval '365 days')::text")).scalar()
            c.execute(text(GATE), {"c": cut})
            c.execute(text("DELETE FROM audit_events WHERE id = 'old'"))
    owner.dispose()

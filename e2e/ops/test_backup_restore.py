"""Step C: backup and restore of the identity database, on a REAL PostgreSQL server (throw-away cluster, like test_identity_db.py).
The schema below is a copy of what WP3's migration 0001 creates for audit_events (same columns, same function and triggers),
reduced to the tables the checks look at. identity-backup.sh and post-migrate.sql are the real files."""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from conftest import ROOT, run_web
from test_identity_db import PGBIN, PW, cluster  # noqa: F401  (fixture)

pytestmark = pytest.mark.skipif(PGBIN is None or not (PGBIN / "initdb").exists() or not shutil.which("psql"), reason="no PostgreSQL server binaries")

SCRIPT = ROOT / "deploy/postgres/identity-backup.sh"
SQLDIR = ROOT / "deploy/postgres"

SCHEMA = """
CREATE TABLE alembic_version (version_num varchar(32) NOT NULL PRIMARY KEY);
CREATE TABLE users (id varchar(36) PRIMARY KEY, username varchar(64) NOT NULL UNIQUE, password_hash text NOT NULL);
CREATE TABLE roles (id varchar(36) PRIMARY KEY, name varchar(64) NOT NULL UNIQUE);
CREATE TABLE audit_events (
  id varchar(36) PRIMARY KEY, occurred_at timestamptz NOT NULL, actor_id varchar(36), actor_username varchar(64),
  action varchar(64) NOT NULL, resource_type varchar(64) NOT NULL, resource_id varchar(128), outcome varchar(16) NOT NULL,
  source_ip varchar(64), user_agent varchar(255), request_id varchar(64), metadata json,
  CONSTRAINT ck_audit_outcome CHECK (outcome IN ('success','failure','denied')));
CREATE FUNCTION aspm_audit_events_immutable() RETURNS trigger LANGUAGE plpgsql AS $fn$
BEGIN RAISE EXCEPTION 'audit_events is append-only'; END $fn$;
CREATE TRIGGER audit_events_no_update_delete BEFORE UPDATE OR DELETE ON audit_events FOR EACH ROW EXECUTE FUNCTION aspm_audit_events_immutable();
CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON audit_events FOR EACH STATEMENT EXECUTE FUNCTION aspm_audit_events_immutable();
INSERT INTO alembic_version VALUES ('0001');
"""
ROWS = """
INSERT INTO users VALUES ('u1','admin','$argon2id$stub'),('u2','operator','$argon2id$stub2');
INSERT INTO roles VALUES ('r1','admin'),('r2','operator');
INSERT INTO audit_events (id, occurred_at, action, resource_type, outcome) VALUES
  ('a1', now(), 'auth.login', 'session', 'success'), ('a2', now(), 'user.create', 'user', 'success'), ('a3', now(), 'auth.login', 'session', 'failure');
"""


def exec_prefix(c, extra_path=True):
    path = f"{PGBIN}:{os.environ['PATH']}"
    return f"env PATH={path} PGHOST={c.sock} PGPORT={c.port} POSTGRES_USER=aspm_admin ASPM_DB_SQL_DIR={SQLDIR}"


def script(c, *args, stdin=None, db="aspm_identity", check=False):
    env = {**os.environ, "PATH": f"{PGBIN}:{os.environ['PATH']}", "PGHOST": str(c.sock), "PGPORT": str(c.port), "POSTGRES_USER": "aspm_admin",
           "ASPM_DB_SQL_DIR": str(SQLDIR), "ASPM_DB_NAME": db}
    r = subprocess.run(["sh", str(SCRIPT), *args], env=env, stdin=stdin, capture_output=True)
    if check:
        assert r.returncode == 0, r.stderr.decode()
    return r


def owner_sql(c, sql, db="aspm_identity"):
    return c.sql("aspm_owner", PW["owner"], sql, db=db)


@pytest.fixture()
def live(cluster):
    """A cluster with roles, a migrated schema (as the owner), the real grants, and some rows."""
    c, tmp = cluster
    assert c.run_init().returncode == 0
    r = owner_sql(c, SCHEMA)
    assert r.returncode == 0, r.stderr
    assert c.migrate_env  # noqa
    e = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
    e["PGPASSWORD"] = PW["owner"]
    r = subprocess.run(["psql", f"postgresql://aspm_owner@127.0.0.1:{c.port}/aspm_identity", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-f", str(SQLDIR / "post-migrate.sql")],
                       env=e, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    # app role inserts through its own grants, owner inserts the rest (the app cannot create users here: it can, ordinary DML)
    assert c.sql("aspm_app", PW["app"], ROWS).returncode == 0
    return c, tmp


def dump(c, tmp):
    p = Path(tmp) / "identity.dump"
    with open(p, "wb") as fh:
        r = script(c, "dump", stdin=None)
    p.write_bytes(r.stdout)
    assert r.returncode == 0, r.stderr.decode()
    assert p.stat().st_size > 1000
    return p


def count(c, table, db="aspm_identity"):
    return c.sql("aspm_owner", PW["owner"], f"SELECT count(*) FROM {table}", db=db).stdout.strip()


def test_dump_uses_the_owner_role_and_is_a_custom_format_archive(live):
    c, tmp = live
    p = dump(c, tmp)
    assert p.read_bytes()[:5] == b"PGDMP"
    listing = subprocess.run([str(PGBIN / "pg_restore"), "-l", str(p)], capture_output=True, text=True).stdout
    assert "audit_events" in listing and "TRIGGER" in listing and "aspm_audit_events_immutable" in listing


def test_scratch_verify_restores_checks_and_prints_row_counts_without_touching_production(live):
    c, tmp = live
    p = dump(c, tmp)
    r = script(c, "scratch-verify", stdin=open(p, "rb"))
    assert r.returncode == 0, r.stderr.decode()
    lines = sorted(r.stdout.decode().split("\n"))
    assert "COUNT audit_events 3" in lines and "COUNT users 2" in lines and "COUNT roles 2" in lines and "COUNT alembic_version 1" in lines
    assert "check ok" in r.stderr.decode()
    assert c.psql_admin("SELECT count(*) FROM pg_database WHERE datname = 'aspm_restore_check'").stdout.strip() == "0", "scratch database must be dropped"
    assert count(c, "audit_events") == "3"


def test_restore_into_an_empty_database_brings_back_data_triggers_and_grants(live):
    c, tmp = live
    p = dump(c, tmp)
    # disaster: the database is gone, a fresh empty one exists (what a new volume plus the init script gives)
    assert c.psql_admin("DROP DATABASE aspm_identity WITH (FORCE)").returncode == 0
    r = script(c, "restore", stdin=open(p, "rb"))
    assert r.returncode == 0, r.stderr.decode()
    assert count(c, "users") == "2" and count(c, "audit_events") == "3"
    # the audit trigger works again, even for the owner
    for sql in ("DELETE FROM audit_events", "UPDATE audit_events SET outcome = 'success'", "TRUNCATE audit_events"):
        x = owner_sql(c, sql)
        assert x.returncode != 0 and "append-only" in x.stderr, sql
    # the application role has exactly its grants again
    assert c.sql("aspm_app", PW["app"], "INSERT INTO audit_events (id, occurred_at, action, resource_type, outcome) VALUES ('a9', now(), 'x', 'y', 'success')").returncode == 0
    assert c.sql("aspm_app", PW["app"], "SELECT count(*) FROM users").stdout.strip() == "2"
    for sql in ("UPDATE audit_events SET outcome = 'denied'", "DELETE FROM audit_events", "TRUNCATE audit_events", "CREATE TABLE t (x int)"):
        x = c.sql("aspm_app", PW["app"], sql)
        assert x.returncode != 0 and "permission denied" in x.stderr, sql
    assert c.psql_admin("SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname='aspm_identity'").stdout.strip() == "aspm_owner"
    assert c.psql_admin("SELECT DISTINCT tableowner FROM pg_tables WHERE schemaname='public'", db="aspm_identity").stdout.strip() == "aspm_owner"


def test_restore_also_creates_the_database_when_it_does_not_exist(live):
    c, tmp = live
    p = dump(c, tmp)
    c.psql_admin("DROP DATABASE aspm_identity WITH (FORCE)")
    assert script(c, "restore", stdin=open(p, "rb")).returncode == 0
    assert count(c, "audit_events") == "3"


def test_restore_refuses_a_database_that_has_data_and_changes_nothing(live):
    c, tmp = live
    p = dump(c, tmp)
    owner_sql(c, "INSERT INTO roles VALUES ('r3','extra')")
    r = script(c, "restore", stdin=open(p, "rb"))
    assert r.returncode == 3 and "not empty" in r.stderr.decode() and "--replace" in r.stderr.decode()
    assert count(c, "roles") == "3"


def test_restore_refuses_while_the_application_is_connected(live):
    c, tmp = live
    p = dump(c, tmp)
    holder = subprocess.Popen(["psql", f"postgresql://aspm_app@127.0.0.1:{c.port}/aspm_identity", "-X", "-q", "-c", "SELECT pg_sleep(20)"],
                              env={**{k: v for k, v in os.environ.items() if not k.startswith("PG")}, "PGPASSWORD": PW["app"]}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            if c.psql_admin("SELECT count(*) FROM pg_stat_activity WHERE datname='aspm_identity' AND usename='aspm_app'").stdout.strip() == "1":
                break
            subprocess.run(["sleep", "0.1"])
        r = script(c, "restore", "--replace", stdin=open(p, "rb"))
        assert r.returncode == 3 and "connected" in r.stderr.decode() and "stop the API" in r.stderr.decode()
        assert count(c, "audit_events") == "3"
    finally:
        holder.kill()


def test_replace_keeps_the_old_database_renamed_and_restores_the_dump(live):
    c, tmp = live
    p = dump(c, tmp)
    owner_sql(c, "INSERT INTO roles VALUES ('r3','extra')")          # state that is NOT in the dump
    r = script(c, "restore", "--replace", stdin=open(p, "rb"))
    assert r.returncode == 0, r.stderr.decode()
    assert count(c, "roles") == "2"
    olds = c.psql_admin("SELECT datname FROM pg_database WHERE datname LIKE 'aspm_identity_old_%'").stdout.split()
    assert len(olds) == 1 and "kept" in r.stderr.decode()
    assert count(c, "roles", db=olds[0]) == "3", "the previous database must be intact"


def test_a_corrupt_dump_fails_cleanly_and_replace_puts_the_old_database_back(live):
    c, tmp = live
    p = dump(c, tmp)
    data = bytearray(p.read_bytes())
    p.write_bytes(bytes(data[:len(data) // 2]))                        # truncated archive
    r = script(c, "scratch-verify", stdin=open(p, "rb"))
    assert r.returncode != 0
    assert c.psql_admin("SELECT count(*) FROM pg_database WHERE datname = 'aspm_restore_check'").stdout.strip() == "0"
    owner_sql(c, "INSERT INTO roles VALUES ('r3','extra')")
    r = script(c, "restore", "--replace", stdin=open(p, "rb"))
    assert r.returncode != 0 and "put back unchanged" in r.stderr.decode()
    assert count(c, "roles") == "3", "the original database must be back, with its data"
    assert c.psql_admin("SELECT count(*) FROM pg_database WHERE datname LIKE 'aspm_identity_old_%'").stdout.strip() == "0"


def test_a_dump_whose_audit_trigger_is_missing_is_rejected(live):
    """If someone dumped a database whose append-only trigger had been dropped, the restore must not pass the checks."""
    c, tmp = live
    c.psql_admin("DROP DATABASE IF EXISTS tampered WITH (FORCE)")
    c.psql_admin("CREATE DATABASE tampered TEMPLATE aspm_identity")   # same content
    assert c.psql_admin("DROP TRIGGER audit_events_no_truncate ON audit_events", db="tampered").returncode == 0
    out = subprocess.run([str(PGBIN / "pg_dump"), "-h", str(c.sock), "-p", str(c.port), "-U", "aspm_owner", "-d", "tampered", "-Fc", "--no-owner", "--no-acl"],
                         capture_output=True, env={**os.environ, "PGPASSWORD": PW["owner"]})
    p = Path(tmp) / "tampered.dump"
    p.write_bytes(out.stdout)
    r = script(c, "scratch-verify", stdin=open(p, "rb"))
    assert r.returncode == 4 and "append-only triggers" in r.stderr.decode()
    c.psql_admin("DROP DATABASE tampered WITH (FORCE)")


def test_checks_catch_widened_application_grants(live):
    c, _ = live
    assert script(c, "check").returncode == 0
    owner_sql(c, "GRANT DELETE ON audit_events TO aspm_app")
    r = script(c, "check")
    assert r.returncode == 4 and "exactly SELECT and INSERT" in r.stderr.decode()
    owner_sql(c, "REVOKE DELETE ON audit_events FROM aspm_app")
    owner_sql(c, "REVOKE UPDATE ON users FROM aspm_app")
    assert script(c, "check").returncode == 4


def test_restore_reapplies_grants_even_if_the_dump_carries_none(live):
    """--no-acl: the dump has no grants at all, so a restored database would be unusable by the API unless post-migrate.sql runs."""
    c, tmp = live
    p = dump(c, tmp)
    listing = subprocess.run([str(PGBIN / "pg_restore"), "-l", str(p)], capture_output=True, text=True).stdout
    assert "ACL" not in listing
    c.psql_admin("DROP DATABASE aspm_identity WITH (FORCE)")
    assert script(c, "restore", stdin=open(p, "rb")).returncode == 0
    assert c.sql("aspm_app", PW["app"], "SELECT count(*) FROM roles").stdout.strip() == "2"


def test_script_prints_no_password_and_rejects_a_bad_database_name(live):
    c, tmp = live
    p = dump(c, tmp)
    r = script(c, "scratch-verify", stdin=open(p, "rb"))
    out = r.stdout.decode() + r.stderr.decode()
    assert all(v not in out for v in PW.values())
    assert script(c, "check", db="x; drop").returncode == 2
    assert script(c, "bogus").returncode == 2


# ---- through deploy/bin/aspm-web (same script, run with a local command prefix instead of `docker compose exec`) ------------------------------------

@pytest.fixture()
def web(live, project):
    c, tmp = live
    run_web(project, "init", "--mode", "systemd")
    bdir = Path(tmp) / "bk"
    env = {"ASPM_DB_EXEC": exec_prefix(c), "ASPM_DB_SCRIPT": str(SCRIPT), "ASPM_BACKUP_DIR": str(bdir)}
    return c, project, bdir, env


def test_aspm_web_backup_writes_a_private_verified_set_and_prunes(web):
    c, project, bdir, env = web
    for _ in range(4):
        r = run_web(project, "backup", env={**env, "ASPM_BACKUP_KEEP": "2"})
        subprocess.run(["sleep", "1.1"])                         # file names carry seconds
    sets = sorted(bdir.glob("identity-*.dump"))
    assert len(sets) == 2, [p.name for p in bdir.iterdir()]
    for f in sets:
        assert (f.stat().st_mode & 0o777) == 0o600
        assert (Path(str(f) + ".sha256")).is_file() and (Path(str(f) + ".manifest")).is_file()
    assert (bdir.stat().st_mode & 0o777) == 0o700
    assert "COUNT audit_events 3" in sets[-1].with_name(sets[-1].name + ".manifest").read_text()
    assert "restore proven" in r.stdout and "ASPM_TOTP_ENCRYPTION_KEYS" in r.stdout
    assert PW["owner"] not in r.stdout + r.stderr


def test_aspm_web_backup_verify_detects_tampering(web):
    c, project, bdir, env = web
    run_web(project, "backup", env=env)
    f = next(bdir.glob("identity-*.dump"))
    assert "ok" in run_web(project, "backup-verify", str(f), env=env).stdout
    os.chmod(f, 0o600)
    f.write_bytes(f.read_bytes()[:-50] + b"x" * 50)
    r = run_web(project, "backup-verify", str(f), env=env, check=False)
    assert r.returncode != 0 and "checksum" in r.stderr


def test_aspm_web_backup_verify_detects_a_manifest_mismatch(web):
    c, project, bdir, env = web
    run_web(project, "backup", env=env)
    f = next(bdir.glob("identity-*.dump"))
    m = Path(str(f) + ".manifest")
    m.write_text(m.read_text().replace("COUNT users 2", "COUNT users 5"))
    r = run_web(project, "backup-verify", str(f), env=env, check=False)
    assert r.returncode != 0 and "differ" in r.stderr


def test_aspm_web_restore_round_trip_after_disaster(web):
    c, project, bdir, env = web
    run_web(project, "backup", env=env)
    f = next(bdir.glob("identity-*.dump"))
    c.psql_admin("DROP DATABASE aspm_identity WITH (FORCE)")
    r = run_web(project, "restore", str(f), env=env)
    assert count(c, "audit_events") == "3" and "aspm-web up" in r.stdout
    r = run_web(project, "restore", str(f), env=env, check=False)          # now it is not empty
    assert r.returncode != 0 and "not empty" in r.stderr


def test_aspm_web_restore_refuses_a_damaged_file_before_touching_the_database(web):
    c, project, bdir, env = web
    run_web(project, "backup", env=env)
    f = next(bdir.glob("identity-*.dump"))
    f.write_bytes(f.read_bytes() + b"junk")
    c.psql_admin("DROP DATABASE aspm_identity WITH (FORCE)")
    r = run_web(project, "restore", str(f), env=env, check=False)
    assert r.returncode != 0 and "checksum" in r.stderr
    assert c.psql_admin("SELECT count(*) FROM pg_database WHERE datname='aspm_identity'").stdout.strip() == "0"


def test_failed_dump_leaves_no_partial_file(web):
    c, project, bdir, env = web
    c.psql_admin("DROP DATABASE aspm_identity WITH (FORCE)")
    r = run_web(project, "backup", env=env, check=False)
    assert r.returncode != 0 and not list(bdir.glob("identity-*"))

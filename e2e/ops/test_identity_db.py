"""Step A: the identity database roles, tested on a REAL PostgreSQL server (the postgres binaries of the machine).
Skipped when no PostgreSQL server is installed. It starts a throw-away cluster on a random loopback port, runs the real
init script and the real migrate.sh against it, and then connects as aspm_app with a password, over TCP, like the API does."""
import os
import shutil
import socket
import subprocess
import tempfile
from pathlib import Path

import pytest

from conftest import ROOT

PGBIN = next((Path(p) for p in sorted(Path("/usr/lib/postgresql").glob("*/bin"), reverse=True)), None) if Path("/usr/lib/postgresql").exists() else None
pytestmark = pytest.mark.skipif(PGBIN is None or not (PGBIN / "initdb").exists() or not shutil.which("psql"), reason="no PostgreSQL server binaries")

INIT = ROOT / "deploy/postgres/initdb.d/10-identity-roles.sh"
MIGRATE = ROOT / "deploy/api/migrate.sh"
POST = ROOT / "deploy/postgres/post-migrate.sql"
PW = {"admin": "a" * 48, "owner": "b" * 48, "app": "c" * 48}

# What WP3's migrations will create, reduced to what matters for the grants.
SCHEMA = """
CREATE TABLE IF NOT EXISTS alembic_version (version_num varchar(32) PRIMARY KEY);
CREATE TABLE IF NOT EXISTS users (id serial PRIMARY KEY, username text UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (id serial PRIMARY KEY, user_id int REFERENCES users(id));
CREATE TABLE IF NOT EXISTS audit_events (id bigserial PRIMARY KEY, at timestamptz DEFAULT now(), action text NOT NULL, outcome text NOT NULL);
"""


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def as_pg(cmd, **kw):
    """Run a command as the unprivileged postgres user when we are root (the server refuses to run as root)."""
    if os.geteuid() == 0:
        cmd = ["runuser", "-u", "postgres", "--", *cmd]
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


class Cluster:
    def __init__(self, tmp):
        self.dir = Path(tmp)
        self.port = free_port()
        self.sock = self.dir / "sock"
        self.sock.mkdir()
        (self.dir / "pw").write_text(PW["admin"])
        if os.geteuid() == 0:
            shutil.chown(self.dir, "postgres", "postgres")
            shutil.chown(self.sock, "postgres", "postgres")
        r = as_pg([str(PGBIN / "initdb"), "-D", str(self.dir / "data"), "-U", "aspm_admin", "--pwfile", str(self.dir / "pw"),
                   "--auth-host=scram-sha-256", "--auth-local=trust", "-N"])
        assert r.returncode == 0, r.stderr
        r = as_pg([str(PGBIN / "pg_ctl"), "-D", str(self.dir / "data"), "-w", "-l", str(self.dir / "log"),
                   "-o", f"-p {self.port} -c listen_addresses=127.0.0.1 -c unix_socket_directories={self.sock} -c password_encryption=scram-sha-256 -c fsync=off"
                         " -c log_min_messages=fatal", "start"])
        assert r.returncode == 0, r.stderr + (self.dir / "log").read_text()
        self.psql_admin("CREATE DATABASE aspm_identity")

    def env(self):
        return {**os.environ, "PGHOST": str(self.sock), "PGPORT": str(self.port), "PGUSER": "aspm_admin", "PGDATABASE": "aspm_identity"}

    def psql_admin(self, sql, db="postgres"):
        e = {**self.env(), "PGDATABASE": db}
        return subprocess.run(["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-tA", "-c", sql], env=e, capture_output=True, text=True)

    def url(self, user, pw, db="aspm_identity"):
        return f"postgresql://{user}:{pw}@127.0.0.1:{self.port}/{db}"

    def sql(self, user, pw, sql, db="aspm_identity"):
        e = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
        e["PGPASSWORD"] = pw
        return subprocess.run(["psql", self.url(user, pw, db).replace(f":{pw}@", "@"), "-X", "-q", "-tA", "-v", "ON_ERROR_STOP=1", "-c", sql],
                              env=e, capture_output=True, text=True)

    def run_init(self, **over):
        e = {**self.env(), "POSTGRES_USER": "aspm_admin", "POSTGRES_DB": "aspm_identity",
             "ASPM_DB_OWNER_PASSWORD": PW["owner"], "ASPM_DB_APP_PASSWORD": PW["app"]}
        e.update(over)
        for k in [k for k, v in e.items() if v is None]:
            del e[k]
        return subprocess.run(["sh", str(INIT)], env=e, capture_output=True, text=True)

    def migrate_env(self, tmp, stub_audit=True, post=POST):
        stub = Path(tmp) / "python"
        stub.write_text(f"""#!/bin/sh
# stands in for `python -m aspm_api.identity.migrate upgrade`: checks the arguments and which role it is given, then creates the tables
[ "$*" = "-m aspm_api.identity.migrate upgrade" ] || {{ echo "stub: unexpected arguments: $*" >&2; exit 8; }}
case "$ASPM_IDENTITY_DB_URL" in postgresql+psycopg://aspm_owner:*) ;; *) echo "stub: wrong role in migration URL" >&2; exit 9;; esac
url=$(printf '%s' "$ASPM_IDENTITY_DB_URL" | sed -E 's#^postgresql\\+psycopg://#postgresql://#')
schema='{SCHEMA}'
[ "$STUB_SKIP_AUDIT" = 1 ] && schema=$(printf '%s' "$schema" | grep -v audit_events)
printf '%s' "$schema" | psql "$url" -X -q -v ON_ERROR_STOP=1 -f -
[ -z "$STUB_EXTRA_SQL" ] || printf '%s' "$STUB_EXTRA_SQL" | psql "$url" -X -q -v ON_ERROR_STOP=1 -f -
""")
        stub.chmod(0o755)
        return {**{k: v for k, v in os.environ.items() if not k.startswith("PG")},
                "ASPM_IDENTITY_DB_URL": f"postgresql+psycopg://aspm_app:{PW['app']}@127.0.0.1:{self.port}/aspm_identity",
                "ASPM_DB_OWNER_PASSWORD": PW["owner"], "ASPM_MIGRATE_PYTHON": str(stub), "ASPM_POST_MIGRATE_SQL": str(post)}

    def migrate(self, tmp, **kw):
        extra = kw.pop("extra", {})
        env = {**self.migrate_env(tmp, **kw), **extra}
        return subprocess.run(["sh", str(MIGRATE)], env=env, capture_output=True, text=True)

    def stop(self):
        as_pg([str(PGBIN / "pg_ctl"), "-D", str(self.dir / "data"), "-m", "immediate", "stop"])


@pytest.fixture()
def cluster():
    tmp = tempfile.mkdtemp(prefix="aspm-pgtest-", dir=os.environ.get("ASPM_PGTEST_DIR", "/home/claude/work" if os.geteuid() == 0 and Path("/home/claude/work").exists() else None))
    os.chmod(tmp, 0o755)
    c = Cluster(tmp)
    try:
        yield c, tmp
    finally:
        c.stop()
        shutil.rmtree(tmp, ignore_errors=True)


@pytest.fixture()
def ready(cluster):
    c, tmp = cluster
    r = c.run_init()
    assert r.returncode == 0, r.stderr
    r = c.migrate(tmp)
    assert r.returncode == 0, r.stderr
    return c, tmp


def denied(r):
    return r.returncode != 0 and "permission denied" in r.stderr


def test_init_creates_restricted_roles(cluster):
    c, _ = cluster
    assert c.run_init().returncode == 0
    q = c.psql_admin("SELECT rolname, rolsuper, rolcreatedb, rolcreaterole, rolreplication FROM pg_roles WHERE rolname IN ('aspm_owner','aspm_app') ORDER BY 1")
    assert q.stdout.split() == ["aspm_app|f|f|f|f", "aspm_owner|f|f|f|f"]
    assert c.psql_admin("SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname='aspm_identity'").stdout.strip() == "aspm_owner"
    assert c.psql_admin("SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname='public'", db="aspm_identity").stdout.strip() == "aspm_owner"


def test_init_needs_both_passwords_and_prints_none(cluster):
    c, _ = cluster
    r = c.run_init(ASPM_DB_APP_PASSWORD=None)
    assert r.returncode == 1 and "ASPM_DB_APP_PASSWORD" in r.stderr
    assert c.psql_admin("SELECT count(*) FROM pg_roles WHERE rolname LIKE 'aspm_%' AND rolname <> 'aspm_admin'").stdout.strip() == "0"
    r = c.run_init()
    assert PW["owner"] not in r.stdout + r.stderr and PW["app"] not in r.stdout + r.stderr


def test_init_script_also_works_when_sourced_by_bash(cluster):
    c, _ = cluster
    e = {**c.env(), "POSTGRES_USER": "aspm_admin", "POSTGRES_DB": "aspm_identity", "ASPM_DB_OWNER_PASSWORD": PW["owner"], "ASPM_DB_APP_PASSWORD": PW["app"]}
    r = subprocess.run(["bash", "-c", f". {INIT}"], env=e, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_passwords_are_scram_and_network_login_needs_the_right_one(ready):
    c, _ = ready
    assert c.psql_admin("SELECT bool_and(rolpassword LIKE 'SCRAM-SHA-256$%') FROM pg_authid WHERE rolname IN ('aspm_app','aspm_owner')").stdout.strip() == "t"
    assert c.sql("aspm_app", PW["app"], "SELECT 1").returncode == 0
    assert c.sql("aspm_app", "wrong", "SELECT 1").returncode != 0
    assert c.sql("aspm_app", PW["owner"], "SELECT 1").returncode != 0
    e = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
    r = subprocess.run(["psql", f"postgresql://aspm_app@127.0.0.1:{c.port}/aspm_identity", "-w", "-c", "SELECT 1"], env=e, capture_output=True, text=True)
    assert r.returncode != 0, "no password must not be enough"


def test_app_role_can_insert_and_select_audit_rows(ready):
    c, _ = ready
    assert c.sql("aspm_app", PW["app"], "INSERT INTO audit_events (action, outcome) VALUES ('auth.login','success')").returncode == 0
    r = c.sql("aspm_app", PW["app"], "SELECT action, outcome FROM audit_events")
    assert r.stdout.strip() == "auth.login|success"


@pytest.mark.parametrize("sql", [
    "UPDATE audit_events SET outcome = 'success'",
    "DELETE FROM audit_events",
    "TRUNCATE audit_events",
    "ALTER TABLE audit_events ADD COLUMN x int",
    "DROP TABLE audit_events",
    "CREATE TRIGGER t BEFORE DELETE ON audit_events EXECUTE FUNCTION suppress_redundant_updates_trigger()",
])
def test_app_role_cannot_modify_remove_or_reshape_audit_events(ready, sql):
    c, _ = ready
    c.sql("aspm_app", PW["app"], "INSERT INTO audit_events (action, outcome) VALUES ('a','b')")
    r = c.sql("aspm_app", PW["app"], sql)
    assert r.returncode != 0 and ("permission denied" in r.stderr or "must be owner" in r.stderr), r.stderr
    assert c.sql("aspm_owner", PW["owner"], "SELECT count(*) FROM audit_events").stdout.strip() == "1"


def test_app_role_cannot_widen_its_own_audit_privileges(ready):
    """PostgreSQL only WARNS when a non-owner grants without grant option; what counts is that nothing changed."""
    c, _ = ready
    before = c.psql_admin("SELECT relacl::text FROM pg_class WHERE relname='audit_events'", db="aspm_identity").stdout
    for q in ("GRANT ALL ON audit_events TO PUBLIC", "GRANT UPDATE, DELETE ON audit_events TO aspm_app"):
        c.sql("aspm_app", PW["app"], q)
    after = c.psql_admin("SELECT relacl::text FROM pg_class WHERE relname='audit_events'", db="aspm_identity").stdout
    assert before == after
    assert "aspm_app=ar/aspm_owner" in after, after          # a = INSERT, r = SELECT and nothing else
    assert denied(c.sql("aspm_app", PW["app"], "UPDATE audit_events SET outcome='x'"))


def test_app_role_has_normal_dml_on_other_tables_and_sequences(ready):
    c, _ = ready
    s = lambda q: c.sql("aspm_app", PW["app"], q)
    assert s("INSERT INTO users (username) VALUES ('alice')").returncode == 0
    assert s("UPDATE users SET username='bob' WHERE username='alice'").returncode == 0
    assert s("INSERT INTO sessions (user_id) SELECT id FROM users").returncode == 0
    assert s("DELETE FROM sessions").returncode == 0
    assert s("DELETE FROM users").returncode == 0
    assert s("SELECT version_num FROM alembic_version").returncode == 0
    assert denied(s("INSERT INTO alembic_version VALUES ('x')"))


def test_app_role_cannot_create_objects_or_reach_other_databases(ready):
    c, _ = ready
    s = lambda q, db="aspm_identity": c.sql("aspm_app", PW["app"], q, db)
    assert denied(s("CREATE TABLE evil (x int)"))
    assert denied(s("CREATE SCHEMA evil"))
    assert s("SELECT 1", db="postgres").returncode != 0, "aspm_app must not connect to the maintenance database"
    assert denied(s("CREATE ROLE intruder"))
    assert c.psql_admin("SELECT rolsuper FROM pg_roles WHERE rolname='aspm_app'").stdout.strip() == "f"


def test_new_table_gets_no_grant_until_post_migrate_runs(ready):
    c, tmp = ready
    assert c.sql("aspm_owner", PW["owner"], "CREATE TABLE later (id int)").returncode == 0
    assert denied(c.sql("aspm_app", PW["app"], "SELECT * FROM later")), "fail closed: a forgotten grant must not open the table"
    assert c.migrate(tmp).returncode == 0
    assert c.sql("aspm_app", PW["app"], "SELECT * FROM later").returncode == 0


def test_migrate_is_idempotent_and_reports_success(ready):
    c, tmp = ready
    r = c.migrate(tmp)
    assert r.returncode == 0 and "INSERT/SELECT only on audit_events" in r.stdout
    assert PW["owner"] not in r.stdout + r.stderr and PW["app"] not in r.stdout + r.stderr


def test_migration_fails_when_the_audit_table_is_missing(cluster):
    c, tmp = cluster
    assert c.run_init().returncode == 0
    r = c.migrate(tmp, extra={"STUB_SKIP_AUDIT": "1"})
    assert r.returncode == 3 and "applying grants failed" in r.stderr


def test_verification_catches_a_broken_grant_script(ready):
    c, tmp = ready
    bad = Path(tmp) / "bad.sql"
    bad.write_text("GRANT UPDATE ON TABLE public.audit_events TO aspm_app;\n")
    r = c.migrate(tmp, post=bad)
    assert r.returncode == 4 and "VERIFICATION FAILED" in r.stderr


def test_migration_runs_as_owner_not_as_app(cluster):
    c, tmp = cluster
    assert c.run_init().returncode == 0
    r = c.migrate(tmp)          # the stub exits 9 if the URL it receives does not name aspm_owner
    assert r.returncode == 0, r.stderr


def test_owner_password_must_be_plain_alphanumeric(cluster):
    c, tmp = cluster
    r = c.migrate(tmp, extra={"ASPM_DB_OWNER_PASSWORD": "a#b@c/d"})
    assert r.returncode == 1 and "letters and digits" in r.stderr


def test_migrate_job_replaces_host_and_port_for_the_container_network(cluster):
    """systemd mode: api.env says 127.0.0.1:5433, unreachable from inside the job's container. ASPM_DB_HOSTPORT fixes host and port only."""
    c, tmp = cluster
    assert c.run_init().returncode == 0
    wrong = c.migrate(tmp)                                                                   # URL points at the real port: works
    assert wrong.returncode == 0, wrong.stderr
    env = c.migrate_env(tmp)
    env["ASPM_IDENTITY_DB_URL"] = f"postgresql+psycopg://aspm_app:{PW['app']}@127.0.0.1:1/aspm_identity"      # nothing listens on port 1
    r = subprocess.run(["sh", str(MIGRATE)], env=env, capture_output=True, text=True)
    assert r.returncode != 0
    env["ASPM_DB_HOSTPORT"] = f"127.0.0.1:{c.port}"
    r = subprocess.run(["sh", str(MIGRATE)], env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert PW["owner"] not in r.stdout + r.stderr

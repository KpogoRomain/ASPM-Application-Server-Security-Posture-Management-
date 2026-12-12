#!/bin/sh
# Runs ONCE, on the first start of an empty identity-pgdata volume (official postgres image mechanism).
# It may be executed OR sourced by the image entrypoint, so: no `set -u`, no stray `exit`.
#
# Roles (decision 5, MASTER-002 WP3: "the application DB role has INSERT and SELECT only on audit_events"):
#   aspm_admin  cluster superuser (POSTGRES_USER). Maintenance only. Never in any application URL.
#   aspm_owner  owns the database and every table. Used ONLY by the one-shot identity-migrate service (DDL).
#   aspm_app    used by the API. No DDL. Table grants are applied by deploy/postgres/post-migrate.sql after each migration.
# Passwords come from the container environment (secrets file); they are read by psql itself with \set ... `printenv`,
# so they never appear on a command line and never in a log.

set -e

if [ -z "$ASPM_DB_OWNER_PASSWORD" ] || [ -z "$ASPM_DB_APP_PASSWORD" ]; then
  echo "identity-db init: ASPM_DB_OWNER_PASSWORD and ASPM_DB_APP_PASSWORD must be set (run: deploy/bin/aspm-web init)" >&2
  exit 1
fi

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\set owner_pw `printenv ASPM_DB_OWNER_PASSWORD`
\set app_pw `printenv ASPM_DB_APP_PASSWORD`

CREATE ROLE aspm_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD :'owner_pw' CONNECTION LIMIT 5;
CREATE ROLE aspm_app   LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD :'app_pw'   CONNECTION LIMIT 15;

-- the database and the public schema belong to the owner; nobody else may create objects
SELECT 'ALTER DATABASE ' || quote_ident(current_database()) || ' OWNER TO aspm_owner' \gexec
SELECT 'REVOKE ALL ON DATABASE ' || quote_ident(current_database()) || ' FROM PUBLIC' \gexec
SELECT 'GRANT CONNECT ON DATABASE ' || quote_ident(current_database()) || ' TO aspm_owner, aspm_app' \gexec
REVOKE CONNECT ON DATABASE postgres FROM PUBLIC;
ALTER SCHEMA public OWNER TO aspm_owner;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO aspm_app;

-- application role guard rails
ALTER ROLE aspm_app SET statement_timeout = '60s';
ALTER ROLE aspm_app SET idle_in_transaction_session_timeout = '60s';
SQL

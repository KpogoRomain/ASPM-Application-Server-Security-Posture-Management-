#!/bin/sh
# One-shot: apply the identity database migrations as aspm_owner, then (re)apply and VERIFY the least-privilege grants.
# Runs as the compose service identity-migrate and, in systemd mode, through  deploy/bin/aspm-web migrate.
# Needs: ASPM_IDENTITY_DB_URL (the API URL, role aspm_app: only scheme, host, port and database are taken from it)
#        ASPM_DB_OWNER_PASSWORD. Secrets are passed through the environment, never on a command line.
set -eu

die() { echo "aspm-migrate: $1" >&2; exit "${2:-1}"; }

[ -n "${ASPM_IDENTITY_DB_URL:-}" ] || die "ASPM_IDENTITY_DB_URL is empty"
[ -n "${ASPM_DB_OWNER_PASSWORD:-}" ] || die "ASPM_DB_OWNER_PASSWORD is empty"
case "$ASPM_DB_OWNER_PASSWORD" in *[!A-Za-z0-9]*) die "ASPM_DB_OWNER_PASSWORD may contain letters and digits only (aspm-web init generates such a value)";; esac

# In systemd mode api.env points at 127.0.0.1:<published port> (for the host unit), which is not reachable from inside this
# container: compose/api.yml sets ASPM_DB_HOSTPORT=identity-db:5432 for the job, and only host and port are replaced.
if [ -n "${ASPM_DB_HOSTPORT:-}" ]; then
  ASPM_IDENTITY_DB_URL=$(printf '%s' "$ASPM_IDENTITY_DB_URL" | sed -E "s#@[^/@]*/#@${ASPM_DB_HOSTPORT}/#")
fi

SQL_FILE="${ASPM_POST_MIGRATE_SQL:-/opt/aspm-api/post-migrate.sql}"
[ -f "$SQL_FILE" ] || die "grant script not found: $SQL_FILE"

# owner URL for the migration code (has the password), and a password-less URL for psql (password goes in PGPASSWORD)
OWNER_URL=$(printf '%s' "$ASPM_IDENTITY_DB_URL" | sed -E "s#^([A-Za-z0-9+_.-]+://)[^@/]*@#\1aspm_owner:${ASPM_DB_OWNER_PASSWORD}@#")
PSQL_URL=$(printf '%s' "$ASPM_IDENTITY_DB_URL" | sed -E 's#^postgresql\+[A-Za-z0-9_]+://#postgresql://#; s#^(postgresql://)[^@/]*@#\1aspm_owner@#')
case "$PSQL_URL" in postgresql://aspm_owner@*) ;; *) die "ASPM_IDENTITY_DB_URL is not a PostgreSQL URL with credentials";; esac

# 1. schema migrations (WP3). [VERIFIED] CHANGELOG 1.2.3: `python -m aspm_api.identity.migrate upgrade`, URL from
#    ASPM_IDENTITY_DB_URL. WP3's own grants step is harmless here: step 2 below is the authority and runs after it.
ASPM_IDENTITY_DB_URL="$OWNER_URL" "${ASPM_MIGRATE_PYTHON:-python}" -m aspm_api.identity.migrate upgrade \
  || die "schema migration failed" 2

# 2. grants
PGPASSWORD="$ASPM_DB_OWNER_PASSWORD" psql "$PSQL_URL" -X -q -v ON_ERROR_STOP=1 -f "$SQL_FILE" >/dev/null \
  || die "applying grants failed" 3

# 3. verify: the application role must not be able to change or remove audit rows, nor create anything
bad=$(PGPASSWORD="$ASPM_DB_OWNER_PASSWORD" psql "$PSQL_URL" -X -tA -v ON_ERROR_STOP=1 -c "
  SELECT has_table_privilege('aspm_app','public.audit_events','UPDATE')
      OR has_table_privilege('aspm_app','public.audit_events','DELETE')
      OR has_table_privilege('aspm_app','public.audit_events','TRUNCATE')
      OR has_schema_privilege('aspm_app','public','CREATE')
      OR NOT has_table_privilege('aspm_app','public.audit_events','INSERT')
      OR NOT has_table_privilege('aspm_app','public.audit_events','SELECT')") || die "privilege check failed" 3
[ "$bad" = "f" ] || die "VERIFICATION FAILED: aspm_app privileges on audit_events are not INSERT and SELECT only" 4

echo "aspm-migrate: schema up to date; aspm_app is INSERT/SELECT only on audit_events"

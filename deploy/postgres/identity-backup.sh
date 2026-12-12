#!/bin/sh
# Backup, restore and verification of the identity database (users, roles, MFA, sessions, audit log).
# It runs INSIDE the identity-db container (deploy/bin/aspm-web mounts nothing extra: this folder is bind-mounted at /opt/aspm-db)
# and talks to the server over the container's local socket, so no password is needed or printed. The dump and the restore
# use the database OWNER role (aspm_owner): the application role (aspm_app) can neither dump nor restore.
#
#   identity-backup.sh dump                     custom-format dump of the database to stdout
#   identity-backup.sh restore [--replace]      restore a dump (stdin) into an EMPTY database; with --replace the current database
#                                               is renamed (kept), not deleted, and a new one is restored in its place
#   identity-backup.sh scratch-verify           restore a dump (stdin) into a temporary database, run every check, print the row counts
#                                               (COUNT <table> <rows>) on stdout, drop the temporary database. Production is not touched.
#   identity-backup.sh check [database]         run the checks on a database (default: the identity database)
#
# Dumps contain password hashes and encrypted MFA secrets. Mode 600, never in git (aspm-web does that). The Fernet key that
# decrypts the MFA secrets (ASPM_TOTP_ENCRYPTION_KEYS in deploy/web-secrets/api.env) is NOT in the dump: keep it separately.
# Exit codes: 0 ok, 2 usage, 3 refused (database not empty, or the application is connected), 4 a check failed, 5 restore failed.
set -eu

DB="${ASPM_DB_NAME:-aspm_identity}"
ADMIN="${POSTGRES_USER:-aspm_admin}"
OWNER=aspm_owner
APP=aspm_app
SQL_DIR="${ASPM_DB_SQL_DIR:-/opt/aspm-db}"
SCRATCH=aspm_restore_check

say() { echo "identity-backup: $*" >&2; }
die() { say "$1"; exit "${2:-1}"; }
case "$DB" in *[!a-z0-9_]*|"") die "ASPM_DB_NAME must be lower-case letters, digits and underscores" 2;; esac

adm() { psql -X -q -v ON_ERROR_STOP=1 -U "$ADMIN" "$@"; }
own() { psql -X -q -v ON_ERROR_STOP=1 -U "$OWNER" "$@"; }
q()   { psql -X -tA -v ON_ERROR_STOP=1 -U "$ADMIN" -d "$1" -c "$2"; }

exists_db() { [ "$(q postgres "SELECT 1 FROM pg_database WHERE datname = '$1'")" = 1 ]; }
table_count() { q "$1" "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'"; }

# same ownership model as deploy/postgres/initdb.d/10-identity-roles.sh
prepare_db() {
  adm -d postgres -c "CREATE DATABASE $1 OWNER $OWNER"
  adm -d postgres -c "REVOKE ALL ON DATABASE $1 FROM PUBLIC"
  adm -d postgres -c "GRANT CONNECT ON DATABASE $1 TO $OWNER, $APP"
  adm -d "$1" -c "ALTER SCHEMA public OWNER TO $OWNER"
  adm -d "$1" -c "REVOKE ALL ON SCHEMA public FROM PUBLIC"
  adm -d "$1" -c "GRANT USAGE ON SCHEMA public TO $APP"
}

# restore stdin into the (empty, prepared) database $1, then re-apply the grants from the single source of truth
restore_into() {
  pg_restore -U "$OWNER" -d "$1" --no-owner --no-acl --exit-on-error --single-transaction \
    || return 5
  [ -f "$SQL_DIR/post-migrate.sql" ] || { say "grant script not found: $SQL_DIR/post-migrate.sql"; return 5; }
  own -d "$1" -f "$SQL_DIR/post-migrate.sql" >/dev/null || return 5
}

# the checks: structure, the audit guarantees (metadata AND behaviour), and the application role's grants
check_db() {
  d="$1"; bad=0
  fail() { say "CHECK FAILED: $1"; bad=1; }
  [ "$(q "$d" "SELECT count(*) FROM pg_tables WHERE schemaname='public' AND tablename IN ('audit_events','alembic_version','users','roles')")" = 4 ] \
    || fail "an expected table is missing (audit_events, alembic_version, users, roles)"
  rev=$(q "$d" "SELECT string_agg(version_num, ',') FROM alembic_version" 2>/dev/null || true)
  [ -n "$rev" ] || fail "alembic_version is empty: the schema revision is unknown"
  [ "$(q "$d" "SELECT count(*) FROM pg_tables WHERE schemaname='public' AND tableowner <> '$OWNER'")" = 0 ] \
    || fail "a table is not owned by $OWNER"
  # the append-only triggers exist, are enabled, and are the right ones
  [ "$(q "$d" "SELECT count(*) FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
               WHERE c.relname='audit_events' AND NOT t.tgisinternal AND t.tgenabled = 'O'
                 AND t.tgname IN ('audit_events_no_update_delete','audit_events_no_truncate')")" = 2 ] \
    || fail "the append-only triggers on audit_events are missing or disabled"
  own -d "$d" -c "SELECT 1" >/dev/null 2>&1 || fail "cannot connect as $OWNER (the behaviour checks below would prove nothing)"
  # behaviour: even the OWNER cannot truncate (and cannot change or delete a row) while the triggers exist. Each attempt is rolled back.
  if own -d "$d" -c "BEGIN; TRUNCATE audit_events; ROLLBACK;" >/dev/null 2>&1; then fail "TRUNCATE audit_events was NOT refused"; fi
  n=$(q "$d" "SELECT count(*) FROM audit_events")
  if [ "$n" -gt 0 ]; then
    if own -d "$d" -c "BEGIN; UPDATE audit_events SET action = action WHERE id = (SELECT min(id) FROM audit_events); ROLLBACK;" >/dev/null 2>&1; then fail "UPDATE of an audit row was NOT refused"; fi
    if own -d "$d" -c "BEGIN; DELETE FROM audit_events WHERE id = (SELECT min(id) FROM audit_events); ROLLBACK;" >/dev/null 2>&1; then fail "DELETE of an audit row was NOT refused"; fi
    note="update/delete refused on real rows"
  else
    note="audit table is empty: update/delete refusal checked through the trigger definitions only"
  fi
  # grants of the application role
  [ "$(q "$d" "SELECT has_table_privilege('$APP','public.audit_events','SELECT') AND has_table_privilege('$APP','public.audit_events','INSERT')
                  AND NOT has_table_privilege('$APP','public.audit_events','UPDATE') AND NOT has_table_privilege('$APP','public.audit_events','DELETE')
                  AND NOT has_table_privilege('$APP','public.audit_events','TRUNCATE')")" = t ] \
    || fail "$APP privileges on audit_events are not exactly SELECT and INSERT"
  [ "$(q "$d" "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                  WHERE n.nspname = 'public' AND c.relkind IN ('r','p') AND c.relname NOT IN ('audit_events','alembic_version')
                  AND NOT (has_table_privilege('$APP', c.oid, 'SELECT') AND has_table_privilege('$APP', c.oid, 'INSERT')
                       AND has_table_privilege('$APP', c.oid, 'UPDATE') AND has_table_privilege('$APP', c.oid, 'DELETE'))")" = 0 ] \
    || fail "$APP lacks a privilege on an ordinary table"
  [ "$(q "$d" "SELECT has_schema_privilege('$APP','public','CREATE') OR has_table_privilege('$APP','public.alembic_version','UPDATE')")" = f ] \
    || fail "$APP may create objects or change the schema revision"
  [ "$(q "$d" "SELECT has_database_privilege('$APP', current_database(), 'CONNECT')")" = t ] || fail "$APP cannot connect"
  [ "$bad" = 0 ] || return 4
  say "check ok (schema revision $rev; $note)"
}

counts() {
  for t in $(q "$1" "SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY 1"); do
    printf 'COUNT %s %s\n' "$t" "$(q "$1" "SELECT count(*) FROM public.\"$t\"")"
  done
}

drop_scratch() { adm -d postgres -c "DROP DATABASE IF EXISTS $SCRATCH WITH (FORCE)" >/dev/null 2>&1 || true; }

cmd="${1:-}"; [ $# -gt 0 ] && shift
case "$cmd" in
  dump)
    pg_dump -U "$OWNER" -d "$DB" -Fc --no-owner --no-acl ;;

  scratch-verify)
    trap drop_scratch EXIT
    drop_scratch
    prepare_db "$SCRATCH"
    restore_into "$SCRATCH" || die "the dump does NOT restore cleanly" 5
    check_db "$SCRATCH" || die "the restored copy fails its checks" 4
    counts "$SCRATCH" ;;

  restore)
    replace=0
    [ "${1:-}" = "--replace" ] && replace=1
    [ $# -eq 0 ] || [ "$replace" = 1 ] || die "usage: restore [--replace]" 2
    if exists_db "$DB"; then
      active=$(q postgres "SELECT count(*) FROM pg_stat_activity WHERE datname = '$DB' AND pid <> pg_backend_pid()")
      [ "$active" = 0 ] || die "$active session(s) are connected to $DB: stop the API (aspm-web stop / systemctl stop aspm-api) and retry" 3
      if [ "$(table_count "$DB")" != 0 ]; then
        [ "$replace" = 1 ] || die "database $DB is not empty: nothing was changed. To replace it, use --replace (the current one is renamed and kept)" 3
        old="${DB}_old_$(date -u +%Y%m%d%H%M%S)"
        adm -d postgres -c "ALTER DATABASE $DB RENAME TO $old"
        say "the current database was renamed to $old (kept; drop it yourself when you are sure)"
        prepare_db "$DB"
        if restore_into "$DB" && check_db "$DB"; then
          say "restored into $DB"
        else
          rc=$?
          adm -d postgres -c "DROP DATABASE $DB WITH (FORCE)" >/dev/null 2>&1 || true
          adm -d postgres -c "ALTER DATABASE $old RENAME TO $DB"
          die "restore failed: the previous database was put back unchanged" "$rc"
        fi
        exit 0
      fi
    else
      prepare_db "$DB"
    fi
    if restore_into "$DB" && check_db "$DB"; then say "restored into $DB"
    else rc=$?; die "restore or its checks FAILED: the database is left as it is, do not start the API; fix or recreate it and retry" "$rc"; fi ;;

  check) check_db "${1:-$DB}" ;;

  *) die "usage: identity-backup.sh dump | restore [--replace] | scratch-verify | check [database]" 2 ;;
esac

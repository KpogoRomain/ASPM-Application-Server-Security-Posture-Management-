#!/bin/sh
# One-shot identity maintenance, run by the compose service identity-maintenance (aspm-web maintenance ...) and the systemd timers.
#   flush          python -m aspm_api.identity.maintenance flush         every 5 minutes: one audit row per finished lockout window
#   housekeeping   python -m aspm_api.identity.maintenance housekeeping  daily: old login attempts, expired and revoked sessions
#                  both run as the APPLICATION role, with the API's environment (they need its keys), like WP3's OPERATIONS.md says
#   purge [--dry-run]
#                  python -m aspm_api.identity.audit_purge               daily: audit rows older than audit_retention_days, then one audit.purge row
#                  runs as the database OWNER role and needs NO API secret, so the API's keys are removed from its environment.
#                  The database itself refuses any other delete, any younger row, and any role but the table owner (migration 0003).
# If the installed aspm_api lacks the module, the script says so and exits 69 instead of guessing.
set -eu

die() { echo "aspm-maintenance: $1" >&2; exit "${2:-1}"; }

cmd="${1:-}"; [ $# -gt 0 ] && shift
case "$cmd" in
  flush|housekeeping) module=aspm_api.identity.maintenance; set -- "$cmd" "$@"; [ $# -eq 1 ] || die "$cmd takes no argument" 2 ;;
  purge)              module=aspm_api.identity.audit_purge
                      for a in "$@"; do [ "$a" = "--dry-run" ] || die "purge accepts only --dry-run" 2; done ;;
  *) die "usage: aspm-api-maintenance flush | housekeeping | purge [--dry-run]" 2 ;;
esac
[ -n "${ASPM_IDENTITY_DB_URL:-}" ] || die "ASPM_IDENTITY_DB_URL is empty" 2

if [ -n "${ASPM_DB_HOSTPORT:-}" ]; then
  ASPM_IDENTITY_DB_URL=$(printf '%s' "$ASPM_IDENTITY_DB_URL" | sed -E "s#@[^/@]*/#@${ASPM_DB_HOSTPORT}/#")
fi

if [ "$cmd" = purge ]; then
  [ -n "${ASPM_DB_OWNER_PASSWORD:-}" ] || die "ASPM_DB_OWNER_PASSWORD is empty" 2
  case "$ASPM_DB_OWNER_PASSWORD" in *[!A-Za-z0-9]*) die "ASPM_DB_OWNER_PASSWORD may contain letters and digits only" 2;; esac
  ASPM_IDENTITY_DB_URL=$(printf '%s' "$ASPM_IDENTITY_DB_URL" | sed -E "s#^([A-Za-z0-9+_.-]+://)[^@/]*@#\1aspm_owner:${ASPM_DB_OWNER_PASSWORD}@#")
  unset ASPM_DB_OWNER_PASSWORD ASPM_SECRET_KEY ASPM_TOTP_ENCRYPTION_KEYS DOJO_TOKEN DT_TOKEN ASPM_DOJO_WRITE_TOKEN WAZUH_PASS
else
  unset ASPM_DB_OWNER_PASSWORD      # the owner password is never present while the application role works
fi
export ASPM_IDENTITY_DB_URL

PY="${ASPM_MAINT_PYTHON:-python}"
"$PY" -c "import importlib.util, sys; sys.exit(0 if importlib.util.find_spec('$module') else 1)" 2>/dev/null \
  || die "this build has no $module" 69
exec "$PY" -m "$module" "$@"

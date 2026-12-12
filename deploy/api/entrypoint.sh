#!/bin/sh
# Entry point of the ASPM API container (and of the systemd unit through ExecStart in step B).
#   aspm-api-entrypoint serve    refuse unsafe configuration, then run the ASGI server (default)
#   aspm-api-entrypoint <cmd>    run any other command unchanged (shell, python, ...)
# It prints the NAMES of problems, never values.
set -e

[ "${1:-serve}" = "serve" ] || exec "$@"

bad=0
fail() { echo "aspm-api: $1" >&2; bad=1; }

[ -n "${ASPM_IDENTITY_DB_URL:-}" ] || fail "ASPM_IDENTITY_DB_URL is empty"
[ -n "${ASPM_SECRET_KEY:-}" ] || fail "ASPM_SECRET_KEY is empty"
[ "${#ASPM_SECRET_KEY}" -ge 32 ] || fail "ASPM_SECRET_KEY must be at least 32 characters"
[ -n "${ASPM_TOTP_ENCRYPTION_KEYS:-}" ] || fail "ASPM_TOTP_ENCRYPTION_KEYS is empty"

# The API must connect as the restricted role. The owner or the superuser would void the audit INSERT/SELECT-only rule.
case "${ASPM_IDENTITY_DB_URL:-}" in
  sqlite:*) [ "${ASPM_ALLOW_SQLITE_IDENTITY:-0}" = "1" ] || fail "ASPM_IDENTITY_DB_URL is SQLite: production uses the dedicated PostgreSQL (decision 5)";;
  *)
    db_user=$(printf '%s' "${ASPM_IDENTITY_DB_URL:-}" | sed -E 's#^[^:]+://([^:@/]+)[:@].*#\1#')
    case "$db_user" in
      aspm_app) ;;
      *) fail "ASPM_IDENTITY_DB_URL must use the role aspm_app (found a different role)";;
    esac;;
esac

# Separate credentials: asset writes use their own Maintainer token, reads use a read-only one.
if [ -n "${ASPM_DOJO_WRITE_TOKEN:-}" ] && [ "${ASPM_DOJO_WRITE_TOKEN:-}" = "${DOJO_TOKEN:-}" ]; then
  fail "ASPM_DOJO_WRITE_TOKEN and DOJO_TOKEN are identical: reads must use a read-only DefectDojo token"
fi

ASPM_DATA_DIR="${ASPM_DATA_DIR:-}"
if [ -z "$ASPM_DATA_DIR" ]; then
  fail "ASPM_DATA_DIR is empty"
elif [ ! -d "$ASPM_DATA_DIR" ]; then
  fail "ASPM_DATA_DIR is not a directory inside the container (the data folder must be mounted at the SAME absolute path)"
elif [ ! -w "$ASPM_DATA_DIR" ]; then
  fail "ASPM_DATA_DIR is not writable (needed for state.db scan requests and the one-time setup token)"
fi
[ -f "${ASPM_CONFIG:-/app/config/aspm.yml}" ] || fail "config file not found (mount config/ read-only at /app/config)"

# Refuse only when the socket is USABLE by this process: on a host (systemd mode) the socket exists but the unit hides it
# (InaccessiblePaths) or the user is not in the docker group, which is the intended state.
for sock in /var/run/docker.sock /run/docker.sock; do
  if [ -S "$sock" ] && [ -w "$sock" ]; then
    fail "the Docker socket is writable by the API user: it must never be (decision 8). Mount no socket; do not put the API user in the docker group"
  fi
done

[ "$bad" = 0 ] || { echo "aspm-api: refusing to start; fix the configuration listed above (docs/ops/env.md)" >&2; exit 78; }

if [ ! -f "$ASPM_DATA_DIR/state.db" ]; then
  echo "aspm-api: warning: $ASPM_DATA_DIR/state.db does not exist yet; start the orchestrator daemon once so it creates schema v3" >&2
fi

# [VERIFIED] CHANGELOG 1.2.3: ASGI entry point aspm_api.app:get_asgi_app, run with --factory (no arguments).
# --no-proxy-headers on purpose: uvicorn's own X-Forwarded-For handling would rewrite the peer address BEFORE the API's
# trusted-proxy check (ASPM_TRUSTED_PROXIES, backend security/deps.py client_ip) and let any client forge its address,
# which defeats the per-address lockout and falsifies the audit log. The API does that job itself.
exec uvicorn "${ASPM_API_APP:-aspm_api.app:get_asgi_app}" --factory \
  --host "${ASPM_API_HOST:-0.0.0.0}" --port "${ASPM_API_PORT_INTERNAL:-8000}" \
  --workers 1 --no-proxy-headers \
  --no-server-header --timeout-keep-alive 30 --timeout-graceful-shutdown 10

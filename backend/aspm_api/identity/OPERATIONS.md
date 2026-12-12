# WP3 identity: operations (for WP6)

All commands run from the project root with the API's Python environment. Secrets come from the environment or the
service's env file. None of them is ever passed on a command line or printed.

## The three scheduled commands (WP6: copy these exactly)

```bash
# 1. every 5 minutes, APPLICATION role (the API's own environment file)
python -m aspm_api.identity.maintenance flush

# 2. once a day, APPLICATION role (the API's own environment file)
python -m aspm_api.identity.maintenance housekeeping

# 3. once a day, table-OWNER role: ASPM_IDENTITY_DB_URL must be the OWNER's URL, not the application role's
python -m aspm_api.identity.audit_purge
```

There is deliberately **no** `maintenance purge`: removing audit rows needs the database owner role, so it is a separate
module with its own credentials (`maintenance purge` exits 2 and prints this pointer). Commands 1 and 2 need the API's full
environment; command 3 needs only `ASPM_IDENTITY_DB_URL` (the owner's). Exit codes: 0 success, 1 failure, 2 bad usage.

## Environment

| Variable | Needed by | Meaning |
|---|---|---|
| `ASPM_IDENTITY_DB_URL` | everything | identity database. API and `maintenance`: the **application** role. `migrate`, `grants`, `audit_purge`: the **table-owner** role |
| `ASPM_SECRET_KEY` | API, `maintenance`, `bootstrap` | 32+ characters, keys the recovery-code hashes |
| `ASPM_TOTP_ENCRYPTION_KEYS` | API, `maintenance`, `bootstrap` | Fernet key(s), comma separated, first one encrypts |
| `ASPM_DATA_DIR` | API, `bootstrap` | absolute, private directory; holds `bootstrap-token` (mode 0600) while no administrator exists |
| `ASPM_COOKIE_SECURE` | API | `true` (default). `false` only for plain-HTTP development |
| `ASPM_TRUSTED_PROXIES` | API | proxy addresses whose `X-Forwarded-For` is believed; unset behind a proxy and every user shares one address lockout |
| `ASPM_BOOTSTRAP_REQUIRE_TOKEN` | API | `true` (default): the first administrator needs the one-time token |
| `ASPM_DB_APP_ROLE` | `migrate`, `grants` | name of the application role (default `aspm_app`) |
| `ASPM_ARGON2_TIME_COST`, `ASPM_ARGON2_MEMORY_KIB`, `ASPM_ARGON2_PARALLELISM` | API | password hashing cost (defaults 3, 65536, 4; the API warns below the OWASP minimum) |

## One-time setup

```bash
python -m aspm_api.identity.migrate upgrade          # owner role: tables, triggers, grants if the app role exists
psql -d <identity db> -f backend/aspm_api/identity/sql/create_app_role.sql   # then \password aspm_app in psql
python -m aspm_api.identity.migrate grants           # owner role: (re)apply the application role's privileges
```

First administrator: start the API. While no administrator exists it writes `$ASPM_DATA_DIR/bootstrap-token`
(0600, valid 1 hour, deleted on use) and logs the **path and expiry only**. The owner reads the file on the host.
`python -m aspm_api.identity.bootstrap prepare` makes a new one after expiry; `status` and `seed` also exist.

## Scheduled jobs

**1. Lockout summaries and housekeeping** (application role, same environment as the API). Exact commands:

```bash
python -m aspm_api.identity.maintenance flush          # every 5 minutes
python -m aspm_api.identity.maintenance housekeeping   # once a day
```

`flush` writes the single audit row per finished lockout window (`metadata.attempts`). It is the **primary** path.
A sign-in attempt and a read of `GET /audit` also close finished windows, but only as a safety net: they insert at most
the one summary row per window, they are idempotent (concurrent flushers claim the rows atomically, so a window is
never written twice), and a failure in them is logged and swallowed, so they can never block or fail the request.
Without the timer, a lockout that nobody touches again is audited only when someone reads the log or signs in. systemd timer example:

```ini
# aspm-identity-flush.service
[Service]
Type=oneshot
User=aspm
EnvironmentFile=/etc/aspm/api.env
WorkingDirectory=/opt/aspm
ExecStart=/opt/aspm/venv/bin/python -m aspm_api.identity.maintenance flush
# aspm-identity-flush.timer
[Timer]
OnCalendar=*:0/5
Persistent=true
[Install]
WantedBy=timers.target
```

**2. Audit retention** (table-OWNER role, never the application role):

```bash
python -m aspm_api.identity.audit_purge --dry-run      # how many rows would go
python -m aspm_api.identity.audit_purge                # once a day, with ASPM_IDENTITY_DB_URL = the owner URL
```

It removes audit rows older than `audit_retention_days` (Settings, default 365, 90 to 3650) and writes one `audit.purge`
row with the count. The database enforces the rest: only the table owner, only inside this command's transaction, never
rows younger than 90 days, never UPDATE or TRUNCATE. The application role has no DELETE privilege at all.

## Who may manage whom (anti-escalation rules)

These rules are enforced by the API and are not configurable.

1. **You cannot grant a permission you do not hold yourself**, by role (creating or widening a role) or by user (giving a
   user a role).
2. **You can only manage a user whose permissions you hold in full.** Editing, disabling, resetting MFA for, or revoking the
   sessions of a user is refused (`403`, `details[0].reason = target_has_more_privileges`) when that user holds any
   permission you lack. Without this rule a user-manager could take over an administrator's account by resetting its MFA.
3. The last active administrator cannot be disabled or lose the `administrator` role, nobody can disable themselves, and
   the `administrator` role always keeps every active permission.

**Consequence for custom roles.** A role that only has `users.read` and `users.manage` can manage nobody who holds other
permissions. To let someone manage viewers, give their role the viewer permissions as well (and so on for operators);
to let them manage administrators they must be administrators. Example:

```text
role  user-manager = viewer permissions + users.read + users.manage     -> can manage viewers and other user-managers
```

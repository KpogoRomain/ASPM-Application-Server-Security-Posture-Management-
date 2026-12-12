# Identity database: backup, restore, maintenance

What is in the identity database (the `identity-db` container, volume `identity-pgdata`): users, roles, password hashes, MFA secrets (encrypted), sessions, and the **audit log**. It is not DefectDojo, not Dependency-Track and not `state.db`. `./aspmctl backup` covers those; the patch `deploy/patches/aspmctl-backup-identity.patch` (a proposal, not applied) makes it call `aspm-web backup` too.

**Never** run `docker compose down -v` or `docker volume prune` on this machine: they delete `identity-pgdata`.

## What you must keep, and where

| Thing | Where | Why |
| --- | --- | --- |
| The dump files | `backups/identity-*.dump` (mode 600) | the data. Copy them **off this machine** (another host, a disk that is not on VM-1) |
| `ASPM_TOTP_ENCRYPTION_KEYS` | `deploy/web-secrets/api.env` | the dump holds the MFA secrets encrypted with this key. Without it, a restored database cannot verify any TOTP code. Keep a copy **somewhere other than the dumps**; never in the same archive |
| `deploy/web-secrets/identity-db.env` | same folder | the three database passwords. A restore into a new volume needs the same file |

A dump contains password hashes. Treat it like the secrets folder.

## Backup

```
deploy/bin/aspm-web backup
```

It writes `backups/identity-<UTC time>.dump` (PostgreSQL custom format, taken with the database owner role `aspm_owner`), a `.sha256` file and a `.manifest` (row count per table). Then it **restores the dump into a scratch database** (`aspm_restore_check`), runs every check below, records the counts, and drops the scratch database. If the dump does not restore cleanly, the command fails and says so: do not rely on that file. Old sets beyond `ASPM_BACKUP_KEEP` (default 14) are removed. `--no-verify` skips the scratch restore.

The daily timer `aspm-identity-backup.timer` (02:30 UTC, random delay up to 10 minutes) does the same. Look at the last run: `journalctl -u aspm-identity-backup -n 30`.

## Check a backup without restoring it for real

```
deploy/bin/aspm-web backup-verify backups/identity-<time>.dump
```

Checks the checksum, restores into a scratch database, runs the checks, compares the row counts with the manifest. Production is not touched. Do this after copying a dump to another machine, and once a month for the newest one.

## The checks (after every restore, scratch or real)

1. `audit_events`, `alembic_version`, `users`, `roles` exist; `alembic_version` is not empty.
2. Every table is owned by `aspm_owner`.
3. The two append-only triggers on `audit_events` exist and are enabled.
4. **Behaviour:** as the owner, `TRUNCATE audit_events` is refused; if there are audit rows, `UPDATE` and `DELETE` of a row are refused too (each attempt is rolled back).
5. `aspm_app` has exactly `SELECT` and `INSERT` on `audit_events`, `SELECT, INSERT, UPDATE, DELETE` on every other table except `alembic_version` (SELECT only), cannot create objects, and can connect.

The dump carries no grants (`--no-acl`): after loading it, the restore re-applies `deploy/postgres/post-migrate.sql`, the same single source of truth the migration uses, then runs these checks.

## Restore (disaster recovery)

Situation: the database is lost or damaged, or this is a new VM.

1. New VM or new volume: install as in `web-console-install.md` up to `aspm-web up`, with the **same** `identity-db.env` and `api.env` as before (the roles are created from them on the first start of an empty volume). Put the dump, its `.sha256` and the old `ASPM_TOTP_ENCRYPTION_KEYS` back.
2. Stop the API: `sudo systemctl stop aspm-api` (systemd mode; Compose mode: the command stops it for you). The restore refuses while the API is connected.
3. `deploy/bin/aspm-web restore backups/identity-<time>.dump`

   - It checks the checksum first, and restores only into an **empty** database. If the database is not empty it stops and changes nothing.
   - To replace a database that has data (for example to go back to last night): `deploy/bin/aspm-web restore FILE --replace`. The current database is **renamed** to `aspm_identity_old_<time>` and kept, a fresh one is restored, and the checks run. If anything fails, the old database is put back unchanged. When you are sure, drop the old one yourself: `docker exec -i $(docker ps -qf name=identity-db) psql -U aspm_admin -d postgres -c 'DROP DATABASE aspm_identity_old_<time>'`.
4. `deploy/bin/aspm-web up` (applies migrations if the dump is older than the code, re-applies and verifies the grants), then `sudo systemctl start aspm-api` in systemd mode.
5. Sign in. The audit log shows the restore time as a gap: rows written after the dump are not in it.

Exit meanings of the restore script: 3 refused (not empty, or the API is connected), 4 a check failed, 5 the restore itself failed.

## Maintenance jobs

| Job | Command (inside the one-shot container) | Role | Timer |
| --- | --- | --- | --- |
| Close finished lockout windows (one audit summary row each) | `python -m aspm_api.identity.maintenance flush` | application role, API environment | `aspm-maintenance-flush.timer`, every 5 minutes |
| Delete old login attempts (30 days) and sessions that expired a week ago or were revoked a month ago | `python -m aspm_api.identity.maintenance housekeeping` | application role, API environment | `aspm-maintenance-housekeeping.timer`, daily 04:10 UTC |
| Remove audit rows older than `audit_retention_days` (90 to 3650, default 365), then write one `audit.purge` row | `python -m aspm_api.identity.audit_purge` | database **owner** role; **none** of the API's keys are in its environment | `aspm-audit-purge.timer`, daily 03:30 UTC |

Run any of them by hand: `deploy/bin/aspm-web maintenance flush|housekeeping|purge [--dry-run]`. `purge --dry-run` only counts. The database itself refuses every other delete of an audit row, any row younger than 90 days, and any role but the table owner (migration 0003), so a wrong run cannot shorten the audit history.

`aspm-web backup` checks, after every restore, that the audit protection still holds. If a future migration changes it, that check is the alarm.

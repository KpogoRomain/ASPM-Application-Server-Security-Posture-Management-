# ASPM web console: RUNBOOK

Exact commands for the owner. Run everything from the project folder on VM-1 (the folder that holds `.env`). `aspm-web` means `deploy/bin/aspm-web`. Nothing here asks you to paste a secret anywhere: tokens are edited into files with an editor, and every command prints names and statuses, never values.

Two modes exist; the commands below say where they differ. **systemd mode** (API as the `aspm` service on the host) is the recommended one for VM-1. **Compose mode** runs the API as a container.

Details live in `docs/ops/web-console-install.md` (install), `docs/ops/backup-restore.md` (backups) and `docs/ops/env.md` (every setting). This page is the short path.

## 1. Install (once)

1. `aspm-web init --mode systemd` (or `--mode compose`). Creates `deploy/web-secrets/` (mode 700) with generated secrets. Prints nothing secret. Safe to run again: existing files are kept.
2. Install the API (systemd mode only):
   `sudo apt-get install -y libpq5 libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 fonts-dejavu-core`
   `sudo -u aspm .venv/bin/pip install -r backend/requirements.lock.txt -r deploy/api/requirements-pdf.txt`
   `sudo -u aspm .venv/bin/pip install --no-deps -e . -e backend`
   `sudo -u aspm .venv/bin/pip check`
3. With an editor on the server, edit `deploy/web-secrets/web.env` (`ASPM_WEB_HOSTNAME`, `ASPM_TLS_MODE`) and `deploy/web-secrets/api.env` (`DOJO_TOKEN`, `DT_TOKEN`, optional `ASPM_DOJO_WRITE_TOKEN`).
4. `aspm-web check-env` : fix every `FAIL`, read every `WARN`.
5. `aspm-web pin-images` (needs the internet; writes image digests into `web.env`), then `aspm-web build && aspm-web up`.
6. systemd mode: `aspm-web render-units`, run the `sudo` lines it prints, then
   `sudo systemctl enable --now aspm-api aspm-identity-backup.timer aspm-maintenance-flush.timer aspm-maintenance-housekeeping.timer aspm-audit-purge.timer`
7. `aspm-web health` (all lines `UP`), then `aspm-web smoke` (every line `OK`, see section 8).

## 2. First start and the setup token

A fresh install has no administrator and no default password. The first administrator is created in the browser with a one-time setup token.

1. Open `https://<your hostname>/`. The setup page appears only while no administrator exists.
2. Read the token on the server: `sudo cat <data folder>/bootstrap-token` (the data folder is `ASPM_DATA_DIR` in `.env`). The file is mode 600 and the token is valid for **one hour**. It is never written to a log.
3. Token expired or file missing: as the `aspm` user, `.venv/bin/python -m aspm_api.identity.bootstrap prepare` makes a new one and prints its path (not the token). In Compose mode run the same inside the API container: `docker compose exec api python -m aspm_api.identity.bootstrap prepare`.
4. Enter username, display name and password in the browser, then enrol the authenticator app when asked and **save the 10 recovery codes** somewhere other than this server.
5. Immediately create a **second administrator** (user administration). Two administrators is the rule: with one, a lost authenticator has no recovery (section 7).

## 3. Trusting the certificate and moving to a real one

- `internal` (default, `aspm.internal`): `aspm-web proxy-ca aspm-local-ca.crt`, then import that public file as a trusted root on every browser or machine that opens the console.
- Real certificate later: edit `web.env` (`ASPM_TLS_MODE=acme` with `ASPM_ACME_EMAIL` and `ASPM_WEB_HOSTNAME=aspm.<your-domain>`, or `custom` with your files in `deploy/web-secrets/tls/`), run `aspm-web check-env`, then `aspm-web up`.

## 4. Upgrade

Always take a backup first; it is your rollback.

1. `aspm-web backup` (dumps the identity database, proves it restores, prints the file name). Note the file name.
2. Back up the orchestrator state too: `./aspmctl backup` (see `docs/ops/backup-restore.md` for the SQLite-safe patch).
3. Put the new files in place (your normal way of copying files). Then:
   - systemd mode: `sudo -u aspm .venv/bin/pip install -r backend/requirements.lock.txt -r deploy/api/requirements-pdf.txt && sudo -u aspm .venv/bin/pip install --no-deps -e . -e backend && sudo -u aspm .venv/bin/pip check`
   - both modes: `aspm-web check-env && aspm-web build && aspm-web migrate`
4. Restart: systemd mode `sudo systemctl restart aspm-api` and `aspm-web restart`; Compose mode `aspm-web up`.
5. `aspm-web health && aspm-web smoke`.
6. Images: re-run `aspm-web pin-images` only when you want newer base images; it rewrites the digests in `web.env`.

## 5. Rollback

Database migrations only go forward. To go back, return to the old files **and** the matching backup:

1. `sudo systemctl stop aspm-api` (Compose mode: `aspm-web stop`).
2. Put the previous version of the files back, and for systemd mode reinstall its pinned packages (section 4 step 3).
3. Restore the identity database taken in section 4 step 1: `aspm-web restore backups/identity-<time>.dump --replace`. The current database is renamed `aspm_identity_old_<time>` and kept; if a check fails the old one is put back unchanged.
4. `aspm-web up`, start the API, then `aspm-web smoke`.
5. Sessions and audit rows created after the backup are gone from the restored database. The renamed old database still holds them until you drop it.

## 6. Backup and restore

- Daily backups run from `aspm-identity-backup.timer` (14 kept; `ASPM_BACKUP_KEEP` changes it). By hand: `aspm-web backup`.
- Prove a dump is good without touching the live database: `aspm-web backup-verify backups/identity-<time>.dump`.
- Restore into an empty database: `aspm-web restore backups/identity-<time>.dump`. Replace a database that has data: add `--replace` (section 5).
- Copy `backups/` **off this machine**. Keep `ASPM_TOTP_ENCRYPTION_KEYS` (in `deploy/web-secrets/api.env`) in a separate safe place: without it the MFA secrets inside a dump cannot be read.
- Database health on demand: `aspm-web db-check` (structure, grants, and proof that audit rows cannot be changed or deleted).

## 7. Incidents

**Lost authenticator device (MFA).**
1. The user signs in with the password, and enters one of their **recovery codes** where the six-digit code is asked. Each code works once. Then the user enrols the new device.
2. No codes left: another administrator resets it. In the console's user administration, use *Reset MFA* on that user (API: `POST /users/{id}/mfa/reset`). The user then enrols a new device at the next login. The reset is written to the audit trail.
3. **The only administrator lost the device and the recovery codes: there is no supported command to fix this** (the setup page is closed once an administrator exists). That is why section 2 asks for two administrators. Do not edit the database by hand; ask for the missing `bootstrap` reset command (open item reported to the coordinator). Until then, the safe way back is restoring a backup taken before the loss (section 5) only if it holds a second administrator.

**Locked account.** Five wrong passwords or codes lock the account for 15 minutes (per account and per source address). It unlocks by itself; there is no unlock button, by design. Wait the time out, then sign in once with the right password. Do not keep trying: every failure restarts the count. An administrator can see the attempts in the audit trail (action `auth.login`, outcome failure). If the whole office is locked out because of one shared address, the 15 minutes still apply.

**Expired or expiring certificate.** `aspm-web smoke` fails the certificate line when fewer than 14 days are left; `aspm-web check-env` warns too.
- `acme`: renewal is automatic. If it failed, ports 80 and 443 must be reachable from the internet and the name must still point here: `aspm-web logs proxy`. Then `aspm-web restart`.
- `custom`: put the new `fullchain.pem` and `privkey.pem` in `deploy/web-secrets/tls/` (mode 600), `aspm-web check-env`, `aspm-web restart`, `aspm-web smoke`.
- `internal`: the proxy renews its own certificates. Try `aspm-web restart`, then `aspm-web smoke`. Machines need the CA re-imported only if the `proxy-data` volume was deleted (`aspm-web proxy-ca` exports the new one).
- Expired right now and users are blocked: do the `custom`/`acme` steps above; do not tell users to click through the warning for long.

**Other quick checks.** Console down: `aspm-web health`, then `journalctl -u aspm-api -n 50` (systemd mode) or `aspm-web logs api`. Never run `docker compose down -v` or `docker volume prune`: they delete users, MFA and audit.

## 8. Smoke check (after install, upgrade, restore)

`aspm-web smoke` prints one line per item: `OK`, `FAIL` or `SKIP`, never data or secrets. It checks the orchestrator `state.db` (read only), the identity database, the API health route, the proxy certificate (trusted, days left), that the app's own pages `/assets` and `/assets/<name>` are served by the app (the built files live under `/static/`) and the integrations through WP4's selfcheck (DefectDojo, Dependency-Track, Wazuh; unconfigured ones show `SKIP`). Exit code 0 means no `FAIL`. For the reason behind a failing integration line run the selfcheck itself:
- systemd mode: `set -a; . deploy/web-secrets/api.env; set +a; .venv/bin/python -m aspm_api.adapters.selfcheck`
- Compose mode: `docker compose run --rm --no-deps --entrypoint python api -m aspm_api.adapters.selfcheck`

`ASPM_SMOKE_SELFCHECK=0 aspm-web smoke` leaves the integration checks out.

## 9. End-to-end acceptance test

It drives the real console like a person would: administrator login, authenticator code, creating an operator, the operator launching a scan, following it live, seeing findings, and the administrator reading the audit. It also checks the proxy edge (redirect, headers, 413).

**Prepare (once).** The suite needs a dedicated test administrator, because the setup page is closed once your own administrators exist.
1. In the console, as one of your administrators, create the user `aspm-e2e-admin` with the role `administrator` and a temporary password.
2. Sign in as that user in a private browser window, choose its real password, and enrol the authenticator app. The enrolment page shows the secret as text (the base32 key next to the QR code).
3. On the server, with an editor, create `e2e/flow/.state/admin.json` (folder mode 700, file mode 600: `mkdir -p -m 700 e2e/flow/.state && install -m 600 /dev/null e2e/flow/.state/admin.json`) with exactly this content, filled in by you:
   `{"username": "aspm-e2e-admin", "password": "<its password>", "secret": "<the base32 key>"}`
   Nothing is typed into a command line or this chat. The suite never prints these values.
4. Install pytest: `sudo apt install python3-pytest` (or `python3 -m pip install --user pytest`).
5. The scan steps run only against an asset **you are authorised to scan**, which you name: a registered test asset, tool and profile:
   `export ASPM_E2E_ASSET=<asset id> ASPM_E2E_SCANNER=<tool> ASPM_E2E_PROFILE=<profile>`
   Without these three variables the scan steps are skipped and nothing is scanned.

**Run:** `aspm-web e2e`. It fills in the address, the certificate to trust and the connect address from your own settings. A green run ends with `passed` and no `failed`. A lab install with no administrator at all can skip the prepare steps: the suite then creates `aspm-e2e-admin` itself from the setup token file (do not do that on VM-1, you would lose the setup page).

**What it leaves behind, and what you do afterwards:**
- Test operator accounts it creates are disabled again by the suite. Its audit rows stay (that is the point of the audit).
- **After acceptance, disable `aspm-e2e-admin`** in the console and delete `e2e/flow/.state/admin.json`. Keep at least two real administrators.
- To re-run later, enable the account again and recreate the file (step 3).

## 10. VERIFY on VM-1 (not provable in the test sandbox)

- Timers can reach Docker: `sudo systemctl start aspm-identity-backup.service && journalctl -u aspm-identity-backup -n 20`.
- WeasyPrint's own dependencies are pinned: after the first build run `aspm-web verify-pdf --freeze`, and copy the result as `docs/ops/env.md` section 11 says.
- `aspm-web pin-images` wrote digests, and `aspm-web config` shows `@sha256` for the images.
- Send the output of `aspm-web stats` (resource use of the three containers) to the coordinator, to confirm the memory limits fit VM-1.

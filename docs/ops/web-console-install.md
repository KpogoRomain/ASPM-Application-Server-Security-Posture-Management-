# ASPM web console: install and operate

**Document:** ASPM-OPS-INSTALL · **Owner:** WP6 · Reference for every setting: `docs/ops/env.md`.
Run every command from the project root (for example `/opt/aspm`). Nothing here asks you to paste a secret anywhere but into a file on the server.

## 1. Decide two things

**Name.** The console is reached at one DNS name, `ASPM_WEB_HOSTNAME`. The default `aspm.internal` is a private name (the `.internal` ending is reserved for private use) and works with the self-signed mode. For a real certificate the name must belong to a domain you own, for example `aspm.<your-domain>`. You can change it later in one file, nothing else depends on it.

| TLS mode | What it is | You need | Browser |
| --- | --- | --- | --- |
| `internal` (default) | Caddy runs a private CA and signs a certificate for your name | the name resolves to the VM (DNS, or a line in each client's hosts file) | warns until you trust the CA (`aspm-web proxy-ca` exports its public certificate) |
| `acme` | free certificate from Let's Encrypt, renewed automatically | a public DNS name pointing to this machine; ports 80 and 443 reachable from the internet; `ASPM_ACME_EMAIL` | no warning |
| `custom` | a certificate you obtained yourself | `fullchain.pem` and `privkey.pem` in `deploy/web-secrets/tls/` | no warning if the CA is public |

If VM-1 is not reachable from the internet, use `internal`, or `custom` with a certificate from your own organisation. `aspm-web check-env` tells you what is missing for the mode you pick.

## 2. systemd mode (recommended for VM-1: the daemon already runs as `aspm` on the host)

1. Prerequisites: `aspm.service` has run at least once (it creates `data/state.db` at schema v3), and `.env` exists.
2. Install the API into the project's virtualenv, as the `aspm` user, from the pinned set (the exact versions every test ran against; Python 3.12):
   `sudo apt-get install -y libpq5 libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 fonts-dejavu-core`
   `sudo -u aspm .venv/bin/pip install -r backend/requirements.lock.txt -r deploy/api/requirements-pdf.txt`
   `sudo -u aspm .venv/bin/pip install --no-deps -e . -e backend`
   `sudo -u aspm .venv/bin/pip check`
   (`backend/requirements.lock.txt` comes from the coordinator's package. The PDF library is pinned separately: after the first build run `deploy/bin/aspm-web verify-pdf --freeze`, see `docs/ops/env.md` section 11.)
3. Create the settings files (prints nothing secret): `deploy/bin/aspm-web init --mode systemd`
4. Edit `deploy/web-secrets/web.env`: set `ASPM_WEB_HOSTNAME` and `ASPM_TLS_MODE` (and `ASPM_ACME_EMAIL` for `acme`).
5. Edit `deploy/web-secrets/api.env` with an editor: `DOJO_TOKEN` (a read-only Dojo user), `DT_TOKEN` (a read-only Dependency-Track team), and optionally `ASPM_DOJO_WRITE_TOKEN`. How to create them: `docs/ops/env.md` section 5. Leave a token empty and that integration simply shows as unavailable.
6. Validate everything: `deploy/bin/aspm-web check-env`. Fix every `FAIL` line; read every `WARN` line. No value is ever printed.
7. Pin the container images by digest (once; needs the internet): `deploy/bin/aspm-web pin-images`. Then build the API image (used for the database migration and the maintenance jobs; it ends by rendering a real PDF to prove the report path) and start the database and proxy: `deploy/bin/aspm-web build && deploy/bin/aspm-web up`
8. Install the API service and the timers: `deploy/bin/aspm-web render-units` and run the `sudo` lines it prints (the units go to `deploy/systemd/rendered/`). The timers use the same user; that user must be in the `docker` group for the timer jobs only (they talk to Docker), the API unit never gets it.
9. Check: `deploy/bin/aspm-web health` (expect `UP` on all four lines), then open `https://<your name>/`.
10. Timers: `sudo systemctl enable --now aspm-identity-backup.timer aspm-maintenance-flush.timer aspm-maintenance-housekeeping.timer aspm-audit-purge.timer`. Start the first backup by hand once to see it work: `sudo systemctl start aspm-identity-backup.service && journalctl -u aspm-identity-backup -n 20`. Try the purge once without changing anything: `deploy/bin/aspm-web maintenance purge --dry-run`. Backups and restores: `docs/ops/backup-restore.md`.
11. First administrator: the one-time setup token is in `<data folder>/bootstrap-token` (mode 600, valid one hour). Read it on the server; it is never logged.
12. Check and accept: `deploy/bin/aspm-web smoke` (one OK/FAIL/SKIP line per item) and, once your own administrators exist, the end-to-end test `deploy/bin/aspm-web e2e` (preparation in `docs/ops/RUNBOOK.md` section 9). Install, upgrade, rollback and incidents are on one page: `docs/ops/RUNBOOK.md`.

## 3. Compose mode

`deploy/bin/aspm-web init`, edit `web.env` and `api.env` as above, `deploy/bin/aspm-web check-env`, `deploy/bin/aspm-web pin-images`, `deploy/bin/aspm-web build`, `deploy/bin/aspm-web up`, `deploy/bin/aspm-web health`. Install the timers as in systemd step 8 and 10 (`render-units` writes only the timers in this mode).

## 4. Trusting the self-signed CA (`internal` mode)

`deploy/bin/aspm-web proxy-ca aspm-local-ca.crt` writes the **public** certificate of the proxy's private CA. Import it as a trusted root on the computers that open the console, and add `ASPM_WEB_HOSTNAME` to their DNS or hosts file. Never share anything from the `proxy-data` volume other than this file.

## 5. Switching to a real certificate later

Set `ASPM_TLS_MODE=acme` (and `ASPM_ACME_EMAIL`, and a public `ASPM_WEB_HOSTNAME`) or `custom` in `web.env`, run `deploy/bin/aspm-web check-env`, then `deploy/bin/aspm-web up`. For `custom`, replace the files and run `deploy/bin/aspm-web restart` before the old certificate expires; `check-env` warns 14 days ahead.

## 6. Logs, health, rotation

| What | Where | Limit |
| --- | --- | --- |
| API (systemd mode) | `journalctl -u aspm-api -f` | the journal's own cap; optional `deploy/systemd/journald-aspm.conf` sets 300 MB / 1 month machine-wide |
| API, database, proxy (containers) | `docker logs`, `deploy/bin/aspm-web logs [identity-db\|api\|proxy]` | 3 files of 10 MB per container (set in the compose files) |
| Proxy access log | proxy container stdout, JSON; cookies and authorization headers removed | same as above |
| Health | `deploy/bin/aspm-web health` | prints UP or DOWN per component; no secrets |
| Containers | Docker health checks on database, API and proxy | `docker ps` shows `(healthy)` |

The API's own health route, `GET /api/v1/system/health`, touches no dependency, so a DefectDojo outage never restarts the API.

## 7. Everyday commands

`deploy/bin/aspm-web ps | logs | restart | stop | stats | migrate | proxy-validate`. Never run `docker compose down -v` or `docker volume prune`: the volumes `identity-pgdata` (users, MFA, audit) and `proxy-data` (certificates) are not recoverable from the containers.

## 8. When something fails

| Symptom | Likely cause | Action |
| --- | --- | --- |
| `up` stops at `proxy-validate` | a mistake in `deploy/proxy/Caddyfile` or the TLS settings | read the message; `check-env` first |
| `aspm-api` refuses to start | the entrypoint names the problem (role, key length, data folder not writable, Docker socket usable) | `journalctl -u aspm-api -n 50` |
| browser shows a certificate warning | `internal` mode and the CA is not trusted yet | section 4 |
| everyone is locked out at once, or the audit shows `127.0.0.1` for every login | `ASPM_TRUSTED_PROXIES` missing or wrong | `check-env` |
| `api` DOWN but `identity-db` UP | migration not run or database password mismatch | `deploy/bin/aspm-web migrate`, then `check-env` |
| login works but events do not stream | something between browser and proxy buffers responses | `curl -N` the events URL through the proxy; compare with the API port |

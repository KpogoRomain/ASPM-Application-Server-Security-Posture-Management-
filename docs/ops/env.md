# ASPM web console: environment variable contract

**Document:** ASPM-OPS-ENV · **Owner:** WP6 · **Basis:** contracts 1.2.3, backend code of the integrated snapshot (2026-12-08), MASTER-002 §4 and §7
Tags: `[VERIFIED]` read in code or a contract file · `[IMPLEMENTED]` exists in the delivered files, tested here · `[PROPOSED]` new decision · `[VERIFY]` needs a check on the real machine or by the named package · `[OPEN]` needs a decision.

Nothing in this file contains a real secret. Values shown are formats only. **Never paste a secret into chat, a ticket or git.** You create the files on the machine, `deploy/bin/aspm-web init` generates every random secret without printing it, and `deploy/bin/aspm-web check-env` validates everything without printing a single value.

## 1. Where each setting lives

| File | Written by | Read by | Secrets |
| --- | --- | --- | --- |
| `.env` (project root) | `./setup.sh` only | Compose; orchestrator | Yes. **Do not add web console settings here**: setup.sh rewrites it from a fixed key list and would delete them at the next `./aspm update` |
| `config/aspm.yml` | `./setup.sh` | orchestrator **and** API (`aspm.config`), read-only | No |
| `deploy/web-secrets/identity-db.env` | `aspm-web init` | `identity-db` and `identity-migrate` containers only | Yes: PostgreSQL passwords |
| `deploy/web-secrets/api.env` | `aspm-web init`, then you edit the tokens | the API (container or systemd unit), and `identity-migrate` | Yes |
| `deploy/web-secrets/web.env` | `aspm-web init` | `aspm-web` (sourced as shell) and, through it, Compose | No |
| `deploy/web-secrets/tls/` | you (custom TLS mode only) | the proxy container | Yes: private key |

`deploy/web-secrets/` is mode 700 with its own `.gitignore`. It is deliberately **not** `secrets/`: the orchestrator container mounts all of `secrets/` and holds the Docker socket, so the API's and the database's secrets must not sit where it can read them. `[IMPLEMENTED]`

Back up `deploy/web-secrets/api.env` together with each database dump. Without `ASPM_TOTP_ENCRYPTION_KEYS` the stored MFA secrets cannot be decrypted after a restore and every user would have to re-enrol (step C).

## 2. Variables read by the API (`api.env`)

| Variable | Required | Secret | Format / default | Source |
| --- | --- | --- | --- | --- |
| `ASPM_IDENTITY_DB_URL` | yes | yes | `postgresql+psycopg://aspm_app:<password>@identity-db:5432/aspm_identity`; systemd mode host `127.0.0.1`, port `5433`. **The role must be `aspm_app`**; the entrypoint and `check-env` refuse any other | `[VERIFIED]` 1.2.3 |
| `ASPM_SECRET_KEY` | yes | yes | at least 32 characters; generated as 64 hex characters | `[VERIFIED]` identity/settings.py |
| `ASPM_TOTP_ENCRYPTION_KEYS` | yes | yes | one or more Fernet keys, comma-separated (44 URL-safe base64 characters each) | `[VERIFIED]` |
| `DOJO_TOKEN` | for Dojo data | yes | API key of a **read-only** DefectDojo user | 1.2.1 |
| `ASPM_DOJO_WRITE_TOKEN` | optional | yes | API key of a **separate** Maintainer user. Used for asset create, edit and pause, and handed (as `DOJO_TOKEN`, to that child process only) to the `enrich.run` command. Empty: those are unavailable (`enrich.run` answers 501 `FEATURE_DISABLED`). `check-env` warns but does not stop | `[VERIFIED]` 1.2.5 |
| `ASPM_DOJO_PUBLIC_URL` | no | no | `http://<host>:8080`, used for finding links | `[VERIFIED]` |
| `DT_TOKEN` | for DT data | yes | API key of a team with `VIEW_PORTFOLIO` and `VIEW_VULNERABILITY` only | 1.2.1 |
| `WAZUH_INDEXER_URL`, `WAZUH_USER`, `WAZUH_PASS` | for Wazuh data | pass | copied from `.env` by `init` when present | 1.2.1 |
| `WAZUH_API_URL`, `WAZUH_API_USER`, `WAZUH_API_PASS` | no | pass | Wazuh manager API, agent status only | 1.2.1 |
| `ASPM_TRUSTED_PROXIES` | systemd mode: yes | no | comma list of IPs or networks. The API honours `X-Forwarded-For` **only** from these peers. Compose mode: set by `compose/api.yml` to the `edge` subnet. systemd mode: `127.0.0.1/32` | `[VERIFIED]` security/deps.py |
| `ASPM_API_CONTRACTS_DIR` | systemd mode: yes | no | folder with `errors.json` and `permissions.json`. Compose mode: `/app/contracts` | `[VERIFIED]` 1.2.3 |
| `ASPM_CONFIG`, `ASPM_DATA_DIR` | systemd mode: yes | no | path of `config/aspm.yml`; the data folder (same as `.env`). Compose mode: set by the compose file | `[VERIFIED]` |
| `ASPM_COOKIE_SECURE` | no | no | default `true`. `false` only for plain-HTTP development; `check-env` warns | `[VERIFIED]` 1.2.3 |
| `ASPM_MFA_REQUIRED` | no | no | default `true`; `check-env` warns if off | `[VERIFIED]` |
| `ASPM_BOOTSTRAP_REQUIRE_TOKEN` | no | no | default `true`. Do not turn it off: anyone who reaches a fresh install could claim the administrator account | `[VERIFIED]` |
| `ASPM_SESSION_IDLE_MINUTES`, `ASPM_SESSION_ABSOLUTE_HOURS` | no | no | defaults 30 and 12 (contract values) | `[VERIFIED]` |
| `ASPM_API_LOG_LEVEL` | no | no | `INFO` | `[VERIFIED]` |
| `ASPM_API_SSE_POLL_SECONDS`, `ASPM_API_SSE_HEARTBEAT_SECONDS`, `ASPM_API_SSE_MAX_SECONDS` | no | no | 1, 15 and 900 seconds. The proxy has no read timeout, so a stream lasts as long as the API keeps it | `[VERIFIED]` scans/stream.py |
| `ASPM_API_REDACT_FROM_SECRETS_FILE` | no | no | set to `false` in both modes (section 10) | `[VERIFIED]` scans/runtime.py |
| `ASPM_DB_APP_ROLE` | no | no | default `aspm_app`. Leave it: the database scripts of this package create exactly that role | `[VERIFIED]` identity/grants.py |

An empty token is valid: that integration answers `UPSTREAM_UNAVAILABLE` for its own endpoints only and everything else keeps working.

**Test-only, never in production:** `ASPM_ARGON2_TIME_COST`, `ASPM_ARGON2_MEMORY_KIB` weaken password hashing. `check-env` fails if they appear in `api.env`. `ASPM_TEST_*` and `ASPM_CONTRACTS_DIR` belong to the test suites.

## 3. Variables set by the compose file (not in a secrets file)

| Variable | Value | Why |
| --- | --- | --- |
| `ASPM_CONFIG` | `/app/config/aspm.yml` | same config as the orchestrator, read-only |
| `ASPM_DATA_DIR` | the absolute path from `.env` | mounted at the **same absolute path** as in the orchestrator container |
| `ASPM_API_CONTRACTS_DIR` | `/app/contracts` | `./contracts` mounted read-only |
| `ASPM_TRUSTED_PROXIES` | the `edge` subnet | the proxy is the only other member of that network |
| `ASPM_API_REDACT_FROM_SECRETS_FILE` | `false` | `secrets/` is not mounted (section 10) |
| `ASPM_DB_HOSTPORT` | `identity-db:5432` | `identity-migrate` and `identity-maintenance` only: replaces host and port of the database URL, because in systemd mode `api.env` says `127.0.0.1:5433`, which is not reachable from inside a container |
| `TZ`, `HOME`, `XDG_CACHE_HOME`, `MPLCONFIGDIR` | UTC, `/tmp...` | the container filesystem is read-only; caches go to a small tmpfs |

## 4. Deployment settings (`web.env`: read by `aspm-web` and Compose, not by the application)

| Variable | Default | Meaning |
| --- | --- | --- |
| `ASPM_WEB_MODE` | `compose` | `compose`: the API is a container. `systemd`: the API is a host unit; the database and the proxy run in Docker |
| `ASPM_WEB_HOSTNAME` | `aspm.internal` | the DNS name the console is reached at (no scheme, no port, not an IP address) |
| `ASPM_TLS_MODE` | `internal` | `internal` self-signed local CA; `acme` Let's Encrypt; `custom` your own `fullchain.pem` and `privkey.pem` in `deploy/web-secrets/tls/` |
| `ASPM_ACME_EMAIL` | empty | required in `acme` mode |
| `ASPM_PROXY_BIND` | `0.0.0.0` | address the proxy listens on |
| `ASPM_HTTP_PORT`, `ASPM_HTTPS_PORT` | `80`, `443` | host ports of the proxy (port 80 only redirects and answers ACME challenges) |
| `ASPM_PROXY_HEALTH_PORT` | `8081` | loopback port of the proxy's liveness probe |
| `ASPM_PROXY_IMAGE` | `caddy:2.9.1-alpine` | proxy image (2.9.1 is the version the Caddyfile was validated with). Pin it by digest with `aspm-web pin-images` |
| `ASPM_API_PYTHON_IMAGE` | `python:3.12-slim` | base of the API image (the lock file was generated on Python 3.12). Pin it with `aspm-web pin-images` |
| `ASPM_BACKUP_DIR`, `ASPM_BACKUP_KEEP` | `<project>/backups`, `14` | where identity database backups go (absolute path) and how many to keep |
| `ASPM_PROXY_MEM`, `ASPM_API_MEM`, `ASPM_IDENTITY_DB_MEM` | `128m`, `640m`, `256m` | memory limits |
| `ASPM_API_BIND`, `ASPM_API_PORT` | `127.0.0.1`, `8000` | loopback port of the API. In systemd mode it is the port the unit listens on |
| `ASPM_IDENTITY_DB_PORT` | `5433` | systemd mode: loopback port of the identity database |
| `ASPM_IDENTITY_DB_IMAGE` | Dependency-Track's database image if bundled, else `postgres:16-alpine` | change only deliberately. Pin it with `aspm-web pin-images` |
| `ASPM_EDGE_SUBNET` | `172.31.250.0/28` | private network shared by API and proxy; change only if it clashes with yours |
| `ASPM_API_UPSTREAM` | `api:8000` | where the proxy sends `/api/v1` (systemd mode: `127.0.0.1:<ASPM_API_PORT>`, set by an overlay) |
| `ASPM_SPA_DIR` | `frontend/dist`, else a placeholder page | folder of the built front end; chosen by `aspm-web`, never written to |
| `ASPM_API_USER` | `0:0` | user of the API container (compose mode only, section 7) |
| `ASPM_API_APP` | `aspm_api.app:get_asgi_app` | ASGI factory started by the entrypoint `[VERIFIED]` 1.2.3 |

Compose-level settings come from the shell, so `aspm-web` exports `web.env` first. A plain `docker compose` run does not see them and falls back to the defaults.

## 5. Credentials: who may do what

| Credential | Holder | Privilege | Created |
| --- | --- | --- | --- |
| `DOJO_TOKEN` in `.env` | orchestrator only | Writer or Maintainer | `setup.sh` |
| `DOJO_TOKEN` in `api.env` | API | **Reader** | you, in DefectDojo |
| `ASPM_DOJO_WRITE_TOKEN` | asset-write module | Maintainer, no delete | you, in DefectDojo |
| `DT_TOKEN` in `.env` | orchestrator only | BOM upload, project edit | `setup.sh` |
| `DT_TOKEN` in `api.env` | API | read only | you, in Dependency-Track |
| `aspm_admin` | nobody in daily use | cluster superuser | `identity-db.env` |
| `aspm_owner` | `identity-migrate` | DDL on the identity database | `identity-db.env` |
| `aspm_app` | API | table DML; **`audit_events`: SELECT and INSERT only** | `identity-db.env`, URL in `api.env` |

`check-env` stops the start if an API token equals the orchestrator's, if `api.env` holds a database owner or superuser password, or if the URL does not use `aspm_app`. The container entrypoint repeats the role and token checks. `[IMPLEMENTED]`

**Creating the DefectDojo read user** (UI names may differ by version, `[VERIFY]` on your instance): as administrator, *Users → New user* `aspm-api-read` (not superuser), global role **Reader**; log in as that user, open *API v2 key* (`/api/key-v2`) and put the key into `deploy/web-secrets/api.env` with an editor on the server. For asset writes repeat with `aspm-api-write` and the global role **Maintainer**. For Dependency-Track: *Administration → Access Management → Teams → New team* `aspm-api-read`, permissions `VIEW_PORTFOLIO` and `VIEW_VULNERABILITY`, then copy the team's API key.

## 6. Database roles and the audit guarantee

`[IMPLEMENTED]` `deploy/postgres/initdb.d/10-identity-roles.sh` runs once on an empty volume and creates `aspm_owner` and `aspm_app` (neither superuser, no `CREATEDB` or `CREATEROLE`), makes `aspm_owner` the owner of the database and of schema `public`, and removes every privilege from `PUBLIC`. `deploy/postgres/post-migrate.sql` runs after **every** migration, as `aspm_owner`:

- `audit_events`: `SELECT, INSERT` only (no `UPDATE`, `DELETE`, `TRUNCATE`).
- `alembic_version`: `SELECT`. Every other table: `SELECT, INSERT, UPDATE, DELETE`. Sequences: `USAGE, SELECT`.
- A table that has not been through this script gets **no** grant for `aspm_app`, so a forgotten grant fails closed.
- The script fails the migration if `audit_events` is missing, and `migrate.sh` then verifies with `has_table_privilege` that the audit rules hold.

WP3's own `migrate upgrade` also applies a grant list for the same role. The two agree; this package's script runs last and covers every table, so it is the authority. `aspm_owner` can still change the audit table by design (it runs migrations); its password is only in `identity-db.env` and never reaches the API.

## 7. Compose mode and systemd mode

| | systemd mode (**recommended; the owner's VM-1, decision D40**) | Compose mode |
| --- | --- | --- |
| Daemon | `aspm.service` on the host | `orchestrator` container |
| API | `aspm-api.service`, **same user as the daemon** (`aspm`), no capabilities, no docker group | `api` container |
| Proxy | container, host network, reaches the API on `127.0.0.1` | container on the `edge` network |
| Identity database | container, plus loopback `127.0.0.1:5433` | container, private network, no host port |
| `config/aspm.yml` URLs | loopback ports (`http://127.0.0.1:8080`) | service names (`http://defectdojo:8080`) |
| Data folder | the same folder on the host | same absolute path in both containers |

**Rule:** the API runs where the daemon runs, because both read the same `config/aspm.yml`. A container API with host-style `127.0.0.1` URLs would look for DefectDojo inside itself. Mixed setups are not supported.

### File permissions of the data folder

- **systemd mode (recommended):** the daemon and the API run as the same user, so `state.db`, its `-wal` and `-shm` files and `bootstrap-token` are all that user's. Nothing extra is needed; the unit runs with an empty capability set. `[IMPLEMENTED]` and tested by running the entrypoint as an unprivileged user without capabilities.
- **Compose mode:** the orchestrator container is root, so `state.db` is root-owned while the folder belongs to the host user. The API therefore runs as root **inside** its container with every capability dropped except `DAC_OVERRIDE`, a read-only filesystem and `no-new-privileges`; no Docker socket, no `secrets/`. Owner decision of 2026-12-07: accepted as the Compose default. `[VERIFY]` at the first Compose start.

## 8. Sizing for the owner's VM (10 GB minimum) `[PROPOSED]`

`concurrency.global: 1` is the setting `setup.sh` picks below 12 GB. The existing stack already needs Dependency-Track's API server (4 GB minimum, its own file says so), its database 768 MB, DefectDojo about 2 to 3 GB, and a ZAP scan about 4 GB while it runs.

| Service | Memory limit | CPU | Typical | Notes |
| --- | --- | --- | --- | --- |
| `identity-db` | 256 MB | 0.5 | 80 to 150 MB | `shared_buffers=48MB`, `max_connections=20` |
| `api` | 640 MB | 1.0 | 150 to 250 MB | one worker; a PDF report started from the console can reach 400 to 500 MB |
| `identity-migrate` | 256 MB | 0.5 | seconds | exits after each start |
| `proxy` | 128 MB | 0.5 | 20 to 40 MB | Caddy |

Added to the stack: about 0.5 GB typical, 1.1 GB worst case. On 10 GB that leaves room, but not for a ZAP scan, a console-started report and a Dependency-Track re-analysis all at once. These are estimates `[VERIFY]`: run `deploy/bin/aspm-web stats` during a report and a scan and send me the numbers.

## 9. Open items

| # | Item | Owner |
| --- | --- | --- |
| 1 | WeasyPrint `69.0` is verified by the coordinator (a real PDF report). `70.0` exists: stay on 69.0 until it is tested. Add the transitive pins after the first build (section 11) | owner and WP6 |
| 2 | Run `aspm-web pin-images` once (digests of Caddy, the Python base and the database image) | owner |
| 4 | The Compose-mode root default (section 7) at the first Compose start | owner |
| 5 | Memory figures measured on VM-1 (`aspm-web stats`) | owner |

Decided: the API may **not** read `secrets/credentials.yml` (section 10). The Content-Security-Policy was checked against the built SPA by the coordinator (compatible).

## 10. Log redaction and the secrets folder

The API never loads `secrets/credentials.yml`: in Compose mode the folder is not mounted, and in systemd mode the unit hides `<project>/secrets` from the process. WP5's scan-log redaction can mask the values in that file only when it can read it (`ASPM_API_REDACT_FROM_SECRETS_FILE`), so in this package it is set to `false` and the redaction uses **the API's own environment** (every secret in `api.env`) **plus patterns** (bearer tokens, `key=value` pairs with sensitive names, credentials in URLs, JWTs, long hex strings).

What that means: a scanner that echoes the **orchestrator's** own token into `run.log` would not be masked by value, only if it matches a pattern. The reverse choice (let the API read `credentials.yml`) would make the web-facing process able to read every orchestrator credential. The delivered choice favours that separation. `[OPEN]` owner: to choose the other way, set the variable to `true`, and in systemd mode delete the `secrets` entry from `InaccessiblePaths` in the unit.

## 11. Pinned dependencies and images `[IMPLEMENTED]`

- **Python packages:** `backend/requirements.lock.txt` (from the coordinator; Python 3.12) is the exact set every integration test ran against. The API image installs it first (`pip install -r`), then `deploy/api/requirements-pdf.txt`, then the project itself without resolving anything (`pip install --no-deps -e /src -e /src/backend`), and runs `pip check` after each stage. The lock file does not contain WeasyPrint: it is pinned in `requirements-pdf.txt` and `aspm-web build` ends by rendering a real PDF inside the finished image (`aspm-web verify-pdf`). After the first successful build run `aspm-web verify-pdf --freeze` and paste the extra packages it prints into `requirements-pdf.txt`.
- **Host install (systemd mode):** `pip install -r backend/requirements.lock.txt -r deploy/api/requirements-pdf.txt` then `pip install --no-deps -e . -e backend`, plus the system libraries in `docs/ops/web-console-install.md`.
- **Images:** `aspm-web pin-images` pulls the proxy, the Python base and the identity database image and writes `name:tag@sha256:...` to `web.env`. `check-env` warns until it has been run.

## 12. Maintenance and backups `[IMPLEMENTED]`

See `docs/ops/backup-restore.md`. Four systemd timers: `aspm-identity-backup` (`aspm-web backup`), `aspm-maintenance-flush` (every 5 minutes), `aspm-maintenance-housekeeping` (daily) and `aspm-audit-purge` (daily). Only the purge run receives the database **owner** credential (inside its URL), and it receives none of the API's keys; flush and housekeeping run as the application role.

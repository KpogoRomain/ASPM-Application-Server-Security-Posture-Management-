# ASPM backend API (WP1)

Project layout: `backend/`, `contracts/` and `frontend/` sit next to `aspm/` and `tests/` in the project root.

FastAPI app behind `/api/v1`. It is a control plane: it reads the orchestrator (read-only) and
never runs scans. Authorization comes from WP3 (`aspm_api.security`); until that package exists,
every protected route answers `UNAUTHENTICATED` (fail closed). Only `GET /api/v1/system/health` is open.

## Install (from the project root)

    python -m venv .venv && source .venv/bin/activate
    pip install -e ".[dev]"            # the orchestrator (root pyproject.toml)
    pip install -e "backend[dev]"      # this API (add ",postgres" for the PostgreSQL identity database)

## Test

    cd backend && python -m pytest -q

## Contract checks (run before every delivery)

    python contracts/check_conformance.py --app                      # files agree; every route is documented
    python -m pytest contracts/tests/test_integration_wp1_wp3.py -q  # real routes behind WP3's real sessions

`check_conformance.py` also compares the version label of every contract file. It fails while `errors.json` and
`permissions.json` still say 1.2.0 and the other files 1.2.1: that relabel is WP0's.

`contracts/tests/test_e2e_auth_flow.py` runs the whole sign-in flow against the real app. The app starts the identity
layer itself (lifespan: `init_identity()` at start-up, `shutdown_identity()` at shutdown), so the test no longer needs
`E2E_START_IDENTITY_BY_HAND=1`. If the identity database is unreachable or not migrated the API refuses to start.

## Run (smoke test)

    ASPM_CONFIG=config/aspm.yml uvicorn aspm_api.app:get_asgi_app --factory --host 127.0.0.1 --port 8000
    curl -s http://127.0.0.1:8000/api/v1/system/health

## Environment

| Variable | Meaning |
| --- | --- |
| `ASPM_CONFIG` | Path of `config/aspm.yml` (same lookup as the CLI if unset) |
| `ASPM_API_CONTRACTS_DIR` | Folder with `errors.json` and `permissions.json` (default `<project>/contracts`) |
| `ASPM_API_LOG_LEVEL` | Default `INFO` |

The API process needs read access to `data/` (`assets.json`, `state.db`) and write access to the
`data/` folder itself (SQLite WAL readers use a shared-memory file). It never opens `state.db` for
writing and never loads `secrets/credentials.yml`.

## Known limits

- Scans written before OC-1 have no recorded origin (`runs.trigger_kind` is NULL). They are reported as
  `trigger: "cli"`, so the history before OC-1 may include runs that the scheduler started.
- `decision` in the schedule is the scheduling rule only (due, waiting, skipped). The concurrency gate is
  not applied, and a retry cooldown or start window can delay a `run` entry; `reason` says so.
- Findings and dependencies routes are mounted only when WP4's services exist (`aspm_api.adapters.get_services`).
  Until then they are absent (404), except the reserved `POST /findings/{id}/triage` (501).
- Asset writes, schedule overrides and `POST /assets/sync` arrive in wave 3 with WP4's write module.

## Reports and commands (step C)

- **Reports** live in `data/reports`. A report is addressed by its id (the file name without extension); the API never
  accepts a path. The id is checked against a strict pattern and then matched against the *listing* of the folder, so no
  part of a request reaches a filesystem call. Symlinks, directories and foreign files are ignored. If a PDF and an HTML
  file share one id, the PDF is listed and served.
- **Sample reports.** The orchestrator names a sample report exactly like a real one and marks nothing inside it. So the
  API (a) refuses a sample run (409) when a file with the planned name already exists, so a sample can never replace the
  directors' report, and (b) records the sample files it created in `data/reports/.sample-index.json`; a file counts as a
  sample only while its modification time still equals the recorded one.
- **Commands** are the twelve entries of CONTRACTS-001 section 9, defined in `aspm_api/commands/registry.py`: typed
  parameters, fixed arguments, no shell, no free text. Each run is a fresh `python -m aspm --config ...` process with a
  timeout (process group killed), 64 KB of output (redacted: token patterns and the literal values of the API's secrets),
  and an environment without the API-only secrets (`ASPM_SECRET*`, `ASPM_IDENTITY*`, `ASPM_TOTP*`, `ASPM_DOJO_WRITE*`,
  `ASPM_API_*`...). Runs are stored in WP3's `command_runs` table.
- **Single-flight:** `enrich.refresh` and `enrich.run` share one lock, `report.generate` has its own. The lock only knows
  about runs started through this API; the daemon's own enrichment job leaves no "running" mark in `state.db`.
- **Docker:** `cleanup.dry_run` answers `FEATURE_DISABLED` (501) when this process has no Docker CLI and daemon.
- At start-up, runs left `queued` or `running` by a previous process are marked failed. This assumes **one API worker
  process**; with several workers a restart of one would fail the runs of the others.

### Credentials of commands

A command child gets the API's **read** credentials. The only registry entry that writes to DefectDojo, `enrich.run`,
gets `DOJO_TOKEN` replaced by `ASPM_DOJO_WRITE_TOKEN` for that child process only; the write variable itself is never
passed on, and no other command ever sees the write token. If `ASPM_DOJO_WRITE_TOKEN` is not set (or empty), `enrich.run`
is listed as unavailable (its description ends with "Unavailable: ...", the schema has no other place for it) and
executing it answers 501 `FEATURE_DISABLED`. The same applies to `cleanup.dry_run` when Docker is not reachable.

### Deployment facts (WP6)

One worker process (`--workers 1`), the API runs as the `aspm` user, and the image needs `weasyprint` and `matplotlib` (the
report extra). Request bodies are strictly typed: a boolean is `true` or `false`, never `"yes"` or `1`.

## Integrations, monitoring and asset writes (step D)

- `GET /integrations` and `POST /integrations/{id}/check` use WP4's HealthService. The list is always in the fixed order of
  the contract; if WP4 does not report `state_db`, a real read-only probe of `state.db` fills it in. The id of a check is matched
  against that fixed list and never passed on as text.
- `/monitoring/summary|agents|vulnerabilities` use WP4's MonitoringService. A half-available summary keeps the other half
  (the unavailable section is `null`, `meta.partial` is true, `meta.sources.wazuh` says so); when everything is down it is a 502.
- Asset writes (`POST /assets`, `PATCH /assets/{id}`, pause, resume, `PUT /assets/{id}/scans`) and `PATCH /schedules/{asset_id}/{tool}`
  use WP4's AssetWriteService, which writes through the separate DefectDojo write credential and **audits each action itself**
  (so WP1 does not audit these a second time). Bodies are strict; a cadence is a whole number then `m`, `h` or `d`. A write result
  has null `last_scan_at` / `next_scan_at`: WP1 fills them from the orchestrator (the asset cache is refreshed by the daemon's
  sync, so a just-edited asset keeps its previous scan dates until then). A schedule override for a scanner that has no manifest is a 404.
- `POST /assets/sync` is a command run (`assets.sync`, the 13th registry entry, reads DefectDojo only, single-flight).
- Routes whose WP4 service does not exist yet are simply not mounted (404): integrations without `health`, monitoring without
  `monitoring`, asset writes without `asset_write`.
- Command listings carry `available` and `unavailable_reason`. `enrich.run --dry-run` needs no write token; a real run does.

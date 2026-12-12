# ASPM contract changelog

Rules: patch = clarification, minor = additive, major = breaking. Anything touching authentication,
permissions, scan safety or the orchestrator needs owner approval. Dependent work pauses until a
change is approved and announced.

## 1.2.6 (minor, additive) - 2026-12-11 - coordinator; resolves CR-WP1-005 and WP2's request
- `CommandDefinition` gains `available` (boolean) and `unavailable_reason` (string or null). A command whose required credential or
  capability is missing is listed with `available: false` and a short reason (no secrets, no paths); executing it still answers 501.
  The "Unavailable: ..." text in `description` is retired.
- `enrich.run` with `dry_run: true` does not write, so it uses the read token and is available without the write token; with
  `dry_run: false` it needs the write token (rule of 1.2.5, applied per execution, not per listing).
- Version guards: tests must read the contract version from the CHANGELOG at run time. A test that pins the version number in code is
  forbidden (it breaks on every minor change); WP1's "real changelog agrees with the fallback constant" test is withdrawn.
- Clarifications added after the final integration (no schema change): (1) `assets.sync` is the 13th command registry entry (permission
  assets.manage, 300 s, single-flight of its own, read token only); `POST /assets/sync` runs it and is audited as `command.execute`.
  (2) Cadence strings match `^[1-9][0-9]{0,5}[mhd]$` (no leading zero, no zero, at most six digits). (3) An explicit `null` for a command
  parameter is a wrong value (422), not an absent one. (4) Built web files are served from `/static/`; `/assets` and `/assets/<name>` are
  application pages and must always return the app.

## 1.2.5 (minor, additive) - 2026-12-10 - coordinator; resolves CR-WP1-004 and the command credential rule
- `POST /commands/{id}/execute` documents 501 FEATURE_DISABLED (cleanup.dry_run when Docker is not reachable, and any command
  whose required credential is not configured) (CR-WP1-004).
- Command credentials rule: child commands get the API's READ credentials. A registry entry that writes to DefectDojo (today
  only `enrich.run`) gets `DOJO_TOKEN` replaced by `ASPM_DOJO_WRITE_TOKEN` for that child process only; when the write token is not
  configured the entry is listed as unavailable and executing it answers 501. No other command ever receives the write token.
- Bodies are strictly typed: a boolean field accepts only true or false (not "yes", "1"); same for integers and strings.

## 1.2.4 (minor, additive) - 2026-12-09 - coordinator; resolves WP2 D questions and CR-WP3-2
- `Settings` and `SettingsUpdate` gain `audit_retention_days` (integer 90 to 3650, default 365) (CR-WP3-2). Old audit rows are
  removed ONLY by a maintenance command run with the database owner role (never through the API, never by the application
  role); the command writes an `audit.purge` row (action approved) recording how many rows it removed.
- Clarifications (no schema change): role ids in `User.roles`, `Me.roles` and `UserCreate.roles` are role names; a role's `id`
  equals its `name` (lower-case slug). Scan tags in `AssetCreate.scans` and `AssetScanTags` are tool NAMES (nuclei, trivy ...);
  the server writes the `scan:<tool>` tags. Cadence strings are a whole number then m, h or d; the server answers 422 otherwise.
  `PATCH /schedules/{asset_id}/{tool}` returns the Asset. Report downloads are plain GET links (cookie, no CSRF).
- Setup token: the token file must be created at server start while no administrator exists (the owner reads it on the host).
  Today it appears only after a first refused request: WP3 fixes it (a start-up call, no contract change).

## 1.2.3 (minor, additive) - 2026-12-08 - coordinator; resolves WP5 step C questions
- `GET /jobs/{id}/events` documents 429 RATE_LIMITED: at most 5 concurrent streams per user. Clients close the
  stream after `scan.completed` or `scan.failed` (otherwise the browser reconnects forever).
- `scan.log_appended` stays defined but is NOT emitted in v1; log text is polled from `/scans/{id}/logs`.
- Informative facts for deployment: ASGI entry point `aspm_api.app:get_asgi_app` (run with `--factory`);
  migrations `python -m aspm_api.identity.migrate upgrade` (reads ASPM_IDENTITY_DB_URL); contracts folder via
  `ASPM_API_CONTRACTS_DIR`; cookie Secure flag `ASPM_COOKIE_SECURE` (default true, false only for plain-HTTP dev).

## 1.2.2 (minor) - 2026-12-07 - coordinator; resolves WP1 B.1, WP2 C, WP3 B, WP4 A, WP5 B and the DT samples
- `DependencyVulnerability.vulnerability.severity` gains `unassigned` (Dependency-Track reports it, and its
  metrics count it separately). `GET /dependencies/projects/{uuid}/vulnerabilities?severity=` accepts it.
  Finding severity (DefectDojo) is unchanged.
- `POST /auth/login` documents 401 UNAUTHENTICATED (wrong credentials, unknown user, disabled or locked
  account: same answer). `POST /auth/mfa/enroll/start` documents 409 CONFLICT (already enrolled); confirm
  without start stays 422.
- `GET /findings?status=` is an enum of the six values (active, mitigated, false_positive, risk_accepted,
  out_of_scope, duplicate); anything else is VALIDATION_ERROR.
- Setup token (item 6 of 1.1.1) is implemented by WP3 as REQUIRED by default (`ASPM_BOOTSTRAP_REQUIRE_TOKEN`).
  The token goes to `data/bootstrap-token` (0600) ONLY; the log carries just the path and expiry time. Secrets
  never go to logs: ACCEPTED. The OWNER's approval of the token itself is still pending.
- `/monitoring/*` routes belong to WP1 step D (delegating to WP4's MonitoringService, built in WP4 step C).
- Audit volume rule: after an account or address is locked out, further attempts increment a counter in ONE
  audit row per lockout window instead of one row each.
- `mapping-rules.md` gains the Dependency-Track component and vulnerability rules from the real samples.
- All version labels are 1.2.2 (`errors.json` and `permissions.json` included).

## 1.2.1 (minor) - 2026-12-06 - coordinator; resolves WP1 B, WP2 B, WP3 A, WP4 A0, WP5 A.1
- `GET /assets`, `/assets/{id}`, `/assets/{id}/scans`, `/schedules`, `/schedules/due` document a 502
  (CR-WP1-002): they read the asset cache the daemon fills from DefectDojo.
- `DashboardSummary.findings` is now NULLABLE (CR-WP1-003, breaking for clients of 1.2.0, no consumer
  was live): null while its source is unavailable, never zeros. Other sections come from the orchestrator.
- `dojo_test_id` is a STRING on the wire everywhere (`Scan.result` and `scan.completed`). The orchestrator
  stores an integer; WP5's SSE and API layers stringify it.
- `AssetCreate.criticality` loses "none": the orchestrator accepts very high, high, medium, low, very low.
  `Asset.criticality` (read) stays free text because DefectDojo may hold other values.
- Path parameter names in the contract are binding (`{id}`, `{uuid}`, `{asset_id}`, `{tool}`, `{session_id}`,
  `{sid}`, `{run_id}`). `check_conformance.py --app` now compares them exactly.
- Audit actions (registry lives in `security/audit_actions.py`, pattern `<domain>.<verb>`): in addition to
  the examples of CONTRACTS-001 5.9, `auth.logout`, `auth.mfa.enroll`, `auth.password.change`, `auth.csrf`
  (CSRF failure) and `authz.check` (denied permission check, outcome denied) are approved (CR-WP3-1).
- Finding `status` precedence, first match wins: duplicate, false_positive, out_of_scope, risk_accepted,
  mitigated, active. `Finding.environment` is null when the engagement name is not `<tool>-<env>`.
- IF-2 is WP4's `aspm_api/adapters/interfaces.py` (approved as the canonical definition). WP1 adapts to it.
- IF-1 addition: WP3 exports `aspm_api.identity.record_scan_link(scan_id, user_id, api_request_id)`.
- Router mounting: `aspm_api.identity` (attribute `router`) and `aspm_api.scans.router` (attribute `router`).
- Credentials: read adapters reuse the orchestrator's names (DOJO_TOKEN, DT_TOKEN, WAZUH_INDEXER_URL,
  WAZUH_USER, WAZUH_PASS). New, API only: ASPM_DOJO_WRITE_TOKEN (asset writes), and optional
  WAZUH_API_URL, WAZUH_API_USER, WAZUH_API_PASS (agents, Wazuh manager API). Identity: ASPM_IDENTITY_DB_URL,
  ASPM_SECRET_KEY, ASPM_TOTP_ENCRYPTION_KEYS.
- Bootstrap `setup_token` is STILL pending owner approval (WP3 recommends making it required).
- Informative file `mapping-rules.md` added: source-to-contract rules for DefectDojo, Dependency-Track and Wazuh,
  derived from real samples. `original_severity` equals `severity` when no `sev0:` tag exists (the live data has none).

## 1.2.0 (minor, additive) - 2026-12-05 - coordinator (WP0)
- NEW `openapi.yaml` (OpenAPI 3.0.3): every route of CONTRACTS-001 section 7 with `x-access`,
  `x-permission`, request and response schemas. It introduces body and response shapes for endpoints the
  baseline listed without bodies: users, roles, sessions, audit, settings, commands, reports,
  dashboard summary, monitoring, scan tools, scan logs. These shapes are binding from now on.
- NEW `events.schema.json`: the SSE `data` of every job event, derived from what OC-1 really emits.
  Wire rule: in `scan.requested` the `environment` is `production` or `preproduction` (the orchestrator
  stores prod/preprod; WP5's SSE layer maps it). Failed events carry `error_code` (8 codes) and may carry
  `reason`.
- NEW `check_conformance.py` and `tests/test_events_conform.py`: files agree with each other; with `--app`
  every implemented route must be documented; every event the real orchestrator emits validates.
- All contract files now carry one version label (1.2.0). `errors.json` and `permissions.json` content
  unchanged.
- Generated types: `frontend/src/types/api.ts` (openapi-typescript 7). Do not hand-edit.
- `POST /assets/sync` returns 202 with a CommandRun (it runs as a command).
- Reserved routes (`/findings/{id}/triage`, `/scans/{id}/cancel`) are documented with a 501 response.
- Wazuh alerts, FIM and SCA schemas are NOT included yet; they arrive in 1.3 (before Phase 8).
- `bootstrap` `setup_token` is in the schema as optional, marked PENDING OWNER APPROVAL.

## 1.1.1 (minor, additive) - 2026-12-05 - coordinator; item 6 PENDING OWNER APPROVAL
Resolves change requests from WP1 step A and WP2 step A (auth bodies were not specified).
1. `GET /system/info` data: `{api_version, contract_version, orchestrator_schema_version (int|null),
   timezone, features: {scan_cancel: false, findings_triage: false, reports_send: false}}`.
   Never paths, hostnames, upstream versions or secrets.
2. Asset object gains `authorization: {ref, expires} | null` (not a secret: a reference to a document).
3. Auth bodies (CONTRACTS-001 section 2 gave endpoints only):
   - `GET /auth/me` -> `{id, username, display_name, active, mfa_enabled, roles[], permissions[],
     state, session_expires_at}`. Anonymous: 401 UNAUTHENTICATED. Pre-auth session (MFA or password
     step pending): 200 with `state` != "authenticated" and empty `roles` and `permissions`.
     Protected routes called with a pre-auth session: 401 MFA_REQUIRED.
   - `POST /auth/login {username, password}` -> `{state}`. Wrong password, unknown user and locked
     account all answer UNAUTHENTICATED with the same message (no user enumeration); a rate limit
     answers RATE_LIMITED with Retry-After.
   - `POST /auth/mfa/verify {code}` or `{recovery_code}` -> `{state}`.
   - `POST /auth/mfa/enroll/start` -> `{otpauth_uri, secret_b32, qr_svg}`;
     `POST /auth/mfa/enroll/confirm {code}` -> `{recovery_codes: string[]}`.
   - `POST /auth/password/change {current_password, new_password}` -> `{state}`.
   - `POST /auth/logout` -> 204, no body.
4. CSRF cookie: the server sets `aspm_csrf` (Secure, SameSite=Lax, Path=/, readable by script) on
   any response when the browser has none, including the 401 of an anonymous `GET /auth/me`. Every
   POST/PUT/PATCH/DELETE must send it back in `X-CSRF-Token`, compared in constant time. The Secure
   flag is configurable for plain-HTTP development only.
5. IF-1 import path: `aspm_api.security` re-exports `current_user`, `require_permission` and
   `audit_record` (implementation files stay `security/deps.py` and `security/audit.py`). WP3 raises
   `aspm_api.errors.ApiError` (owned by WP1). Only `aspm_api.identity` and `aspm_api.scans` expose a
   `router` for mounting.
6. PENDING OWNER APPROVAL (touches authentication): `POST /setup/bootstrap` body becomes
   `{setup_token, username, password, display_name?}`. The one-time `setup_token` is generated by the
   server while no administrator exists, written once to `data/bootstrap-token` (mode 0600) and the
   log, valid 1 hour, deleted on use. Without it, anyone who can reach a fresh install could claim
   the administrator account. After success the route answers 404.

## 1.1.0 (minor, additive) - 2026-12-05 - approved by coordinator, reflects delivered OC-1
- Scan error codes `REJECTED` and `EXPIRED` added (scan.failed events from the request poller;
  specific cause in `data.reason`).
- Asset schema: `authorization` is read from the `---aspm---` block and exposed as
  `{ref, expires}` or null. Required for manual ZAP and GVM launches (decision 6, step 1).
- Orchestrator settings `scheduler.request_poll_seconds` (default 5) and `scheduler.request_expiry`
  (default 24h) added.
- OC-1 steps 1 to 4 delivered (schema v3, stage hooks and events, request poller). `skipped` and
  `queued` run statuses are never written by the orchestrator and are NOT mapped by the API.

## 1.0.1 (patch) - 2026-12-05
- The database column behind the API field `trigger` is `runs.trigger_kind` (TRIGGER is an SQL keyword).
  API field name unchanged.

## 1.0.0 - 2026-12-04 - FROZEN, approved by owner
- Initial baseline (ASPM-CONTRACTS-001).

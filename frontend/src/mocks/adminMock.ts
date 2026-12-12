// DEVELOPMENT AND TEST ONLY. Invented dependencies, monitoring data, reports, commands, users and settings.
// The rules here imitate the contract (validation, conflicts, permissions); a test validates every answer against openapi.yaml.
import type { ApiErrorCode } from "../api/errors";
import { PERMISSION_IDS, RESERVED_PERMISSIONS } from "../auth/permissions.gen";
import { TOOLS } from "./scanMock";
import type {
  Asset, AuditEvent, CommandDefinition, CommandRun, DependencyComponent, DependencyProject, DependencyVulnerability,
  IntegrationHealth, MonitoringAgent, MonitoringSummary, MonitoringVulnerability, Permission, ReportFile, Role,
  ScheduleEntry, Settings, User, UserSession,
} from "../types/schemas";

const AT = "2026-12-05T08:00:00Z";
const ACTIVE_PERMISSIONS: string[] = PERMISSION_IDS.filter((id) => !RESERVED_PERMISSIONS.includes(id));
const READ = ["dashboard.read", "assets.read", "findings.read", "dependencies.read", "scans.read", "schedules.read", "monitoring.read", "reports.read"];

export interface Reply { status: number; body: unknown; file?: { type: string; text: string } }
export interface Kit {
  ok(data: unknown, meta?: object): Reply;
  fail(status: number, code: ApiErrorCode, message: string, details?: object[]): Reply;
  page<T>(rows: T[], query: URLSearchParams): Reply;
  notFound(): Reply;
  /** A success answer with a status other than 200 (201 or 202). */
  reply(status: number, data: unknown): Reply;
}
export interface Caller { id: string; username: string; permissions: string[] }

const PROJECTS: DependencyProject[] = [
  { uuid: "00000000-0000-4000-8000-000000000001", name: "billing-api", version: "2.4.0", asset_id: "mock-billing", last_bom_import: AT,
    metrics: { critical: 1, high: 2, medium: 0, low: 1, unassigned: 1, components: 3 }, source_url: "https://dt.example.test/projects/1", retrieved_at: AT },
  { uuid: "00000000-0000-4000-8000-000000000002", name: "legacy-batch", version: null, asset_id: null, last_bom_import: null,
    metrics: { critical: 0, high: 0, medium: 0, low: 0, unassigned: 0, components: 0 }, source_url: null, retrieved_at: AT },
];
const COMPONENTS: DependencyComponent[] = [
  { uuid: "c-1", name: "mock-lib", version: "1.0.0", purl: "pkg:npm/mock-lib@1.0.0", vulnerability_count: 3, retrieved_at: AT },
  { uuid: "c-2", name: "mock-http", version: "4.2.1", purl: "pkg:npm/mock-http@4.2.1", vulnerability_count: 1, retrieved_at: AT },
  { uuid: "c-3", name: "mock-util", version: null, purl: null, vulnerability_count: 1, retrieved_at: AT },
];
const sev = ["critical", "high", "high", "low", "unassigned"] as const;
const VULNS: DependencyVulnerability[] = sev.map((severity, i) => ({
  id: `dt-v-${i + 1}`, source: "dependency_track",
  project: { uuid: PROJECTS[0]!.uuid, name: "billing-api", version: "2.4.0", asset_id: "mock-billing" },
  component: { uuid: COMPONENTS[i % 3]!.uuid, name: COMPONENTS[i % 3]!.name, version: COMPONENTS[i % 3]!.version, purl: COMPONENTS[i % 3]!.purl },
  vulnerability: { id: `CVE-2099-10${i}`, source: "NVD", severity, cvss: severity === "unassigned" ? null : 9 - i },
  analysis_state: i === 3 ? "not_set" : "in_triage", source_url: null, retrieved_at: AT,
}));

const AGENTS: MonitoringAgent[] = [
  { id: "001", name: "mock-host-1", status: "active", ip: "192.0.2.11", os: "Ubuntu 24.04", last_keepalive: AT, category: "agent" },
  { id: "002", name: "mock-host-2", status: "disconnected", ip: null, os: null, last_keepalive: null, category: "agent" },
  { id: "003", name: "mock-host-3", status: "pending", ip: "192.0.2.13", os: "Debian 12", last_keepalive: AT, category: "agent" },
];
const WAZUH: MonitoringVulnerability[] = [
  { agent_id: "001", agent_name: "mock-host-1", cve: "CVE-2099-2001", severity: "high", package: "mock-openssl", detected_at: AT, category: "vulnerability" },
  { agent_id: "001", agent_name: "mock-host-1", cve: "CVE-2099-2002", severity: "low", package: null, detected_at: null, category: "vulnerability" },
  { agent_id: "003", agent_name: "mock-host-3", cve: "CVE-2099-2003", severity: "critical", package: "mock-kernel", detected_at: AT, category: "vulnerability" },
];

const COMMANDS: CommandDefinition[] = [
  { id: "doctor", description: "Check the configuration and every connection.", permission: "commands.read", parameters: [], timeout_seconds: 60, single_flight: false, available: true, unavailable_reason: null },
  { id: "export-findings", description: "Write a findings export for one period.", permission: "commands.execute", timeout_seconds: 300, single_flight: true, available: true, unavailable_reason: null,
    parameters: [
      { name: "since_days", type: "integer", required: true, description: "How many days back to include." },
      { name: "format", type: "enum", required: false, description: "File format.", values: ["csv", "json"] },
      { name: "dry_run", type: "boolean", required: false, description: "Count only; write nothing." },
    ] },
  { id: "enrich.run", description: "Add exploit-likelihood data to findings in DefectDojo.", permission: "commands.execute", parameters: [], timeout_seconds: 600, single_flight: true, available: false, unavailable_reason: "The DefectDojo write credential is not configured on the server." },
  // Listed as available, but its credential is gone by the time it runs: the 501 fallback.
  { id: "feeds.refresh", description: "Refresh the exploit-likelihood feeds.", permission: "commands.execute", parameters: [], timeout_seconds: 120, single_flight: false, available: true, unavailable_reason: null },
];

// Contracts 1.2.5/1.2.6: an unavailable command is listed with available=false and a reason; executing it answers 501.
const UNAVAILABLE_COMMANDS = ["enrich.run", "feeds.refresh"];

const SAMPLE_REPORTS: ReportFile[] = [
  { id: "report-2026-q3-en", period_kind: "quarter", period_start: "2026-07-01", period_end: "2026-09-30", language: "en", format: "pdf", size_bytes: 182000, created_at: AT, sample: false },
  { id: "report-sample-fr", period_kind: "month", period_start: "2026-11-01", period_end: "2026-11-30", language: "fr", format: "html", size_bytes: 20480, created_at: AT, sample: true },
];

const bad = (field: string, message: string) => [{ field, message }];
const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const isStrings = (v: unknown) => Array.isArray(v) && v.every((x) => typeof x === "string");
const has = (q: URLSearchParams, key: string) => q.get(key) ?? null;
const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const WEIGHT: Record<string, number> = { "very high": 5, high: 4, medium: 3, low: 2, "very low": 1 };

export function createAdminMock(assets: Asset[], kit: Kit) {
  const { ok, fail, page, notFound, reply } = kit;
  let seq = 0;
  let runSeq = 0;
  const next = (prefix: string) => `${prefix}-${++seq}`;
  const audit: AuditEvent[] = [
    { id: "au-1", occurred_at: "2026-12-05T07:00:00Z", actor_id: "mock-user-admin", actor_username: "admin", action: "auth.login", resource_type: "session", resource_id: null, outcome: "success", request_id: "mock-r1", source_ip: "192.0.2.1", metadata: {} },
    { id: "au-2", occurred_at: "2026-12-05T07:05:00Z", actor_id: null, actor_username: "intruder", action: "auth.login", resource_type: "session", resource_id: null, outcome: "failure", request_id: "mock-r2", source_ip: "192.0.2.99", metadata: { attempts: 3 } },
    { id: "au-3", occurred_at: "2026-12-05T07:10:00Z", actor_id: "mock-user-viewer", actor_username: "viewer", action: "users.create", resource_type: "user", resource_id: "x", outcome: "denied", request_id: "mock-r3", source_ip: null, metadata: { missing: "users.manage" } },
  ];
  const record = (who: Caller, action: string, resource_type: string, resource_id: string | null) =>
    audit.push({ id: next("au"), occurred_at: AT, actor_id: who.id, actor_username: who.username, action, resource_type, resource_id, outcome: "success", request_id: next("mock-w"), source_ip: null, metadata: {} });

  const settings: Settings = { session_idle_minutes: 30, session_absolute_hours: 12, mfa_required: true, password_min_length: 12, lockout_threshold: 5, lockout_minutes: 15, audit_retention_days: 365 };
  const roles: Role[] = [
    { id: "role-admin", name: "administrator", description: "Everything", permissions: ACTIVE_PERMISSIONS, system: true },
    { id: "role-viewer", name: "viewer", description: "Read-only", permissions: READ, system: true },
    { id: "role-operator", name: "operator", description: "Viewer plus launching scans and reports", permissions: [...READ, "scans.launch", "reports.generate", "reports.download", "commands.read"], system: true },
  ];
  const users: User[] = [
    { id: "mock-user-admin", username: "admin", display_name: "Mock admin", active: true, mfa_enabled: true, roles: ["administrator"], created_at: AT, last_login_at: AT },
    { id: "u-analyst", username: "analyst1", display_name: "Mock analyst", active: true, mfa_enabled: false, roles: ["viewer"], created_at: AT, last_login_at: null },
    { id: "u-old", username: "old-user", display_name: "Former user", active: false, mfa_enabled: true, roles: [], created_at: AT, last_login_at: "2026-11-01T08:00:00Z" },
  ];
  const sessionsOf = new Map<string, UserSession[]>([["u-analyst", [{ id: "s-a1", created_at: AT, last_seen_at: AT, expires_at: "2026-12-06T08:00:00Z", user_agent: "Mock Browser", source_ip: "192.0.2.5", current: false }]]]);
  const own: UserSession[] = [
    { id: "s-own-1", created_at: AT, last_seen_at: AT, expires_at: "2026-12-06T08:00:00Z", user_agent: "Mock Browser (this one)", source_ip: "192.0.2.1", current: true },
    { id: "s-own-2", created_at: AT, last_seen_at: AT, expires_at: "2026-12-06T08:00:00Z", user_agent: "Mock Phone", source_ip: null, current: false },
  ];
  const integrations: IntegrationHealth[] = [
    { id: "defectdojo", status: "ok", detail: "Mock: reachable", checked_at: AT, latency_ms: 40 },
    { id: "dependency_track", status: "ok", detail: "Mock: reachable", checked_at: AT, latency_ms: 55 },
    { id: "wazuh", status: "warn", detail: "Mock: slow", checked_at: AT, latency_ms: 900 },
    { id: "docker", status: "unknown", detail: "Mock: no Docker access by design", checked_at: AT, latency_ms: null },
  ];
  const reports = [...SAMPLE_REPORTS];
  const overrides = new Map<string, string>();
  const runs = new Map<string, { run: CommandRun; reads: number; report?: ReportFile; single: boolean }>();

  const newRun = (who: Caller, command_id: string, extra: { report?: ReportFile; single?: boolean } = {}): CommandRun => {
    const run: CommandRun = { id: `cmd-${++runSeq}`, command_id, status: "queued", requested_by: who.id, started_at: null, finished_at: null, output: null, output_truncated: false, error: null };
    runs.set(run.id, { run, reads: 0, report: extra.report, single: extra.single ?? false });
    return run;
  };
  const open = (single?: (r: { single: boolean; run: CommandRun }) => boolean) =>
    [...runs.values()].some((r) => (r.run.status === "queued" || r.run.status === "running") && (single ? single(r) : true));
  /** A run advances one step each time it is read: queued, running, then finished. */
  const advance = (id: string) => {
    const entry = runs.get(id);
    if (!entry) return undefined;
    entry.reads += 1;
    const { run } = entry;
    if (entry.reads === 1) { run.status = "running"; run.started_at = AT; run.output = "[mock] started\n"; }
    else if (run.status === "running") {
      run.status = "succeeded"; run.finished_at = AT; run.output = "[mock] started\n[mock] token=[redacted]\n[mock] done\n";
      if (entry.report && !reports.some((r) => r.id === entry.report!.id)) reports.unshift(entry.report);
    }
    return run;
  };

  const scheduleRows = (): ScheduleEntry[] => assets.flatMap((a) => a.schedule.map((s): ScheduleEntry => {
    const every = overrides.get(`${a.id}/${s.tool}`) ?? s.every;
    const paused = a.status !== "active";
    return {
      asset_id: a.id, tool: s.tool, profile: s.profile, environment: s.environment, target: a.targets.prod_url ?? "", every,
      last_success_at: a.last_scan_at, next_due_at: paused ? null : a.next_scan_at, decision: paused ? "skip" : "wait",
      reason: paused ? "asset is paused" : "not due yet", consecutive_failures: 0,
    };
  })).concat(assets.filter((a) => a.id === "mock-billing").map((a): ScheduleEntry => ({
    asset_id: a.id, tool: "trivy", profile: "image", environment: "production", target: "mock/image:1", every: "12h",
    last_success_at: null, next_due_at: AT, decision: "run", reason: "never scanned", consecutive_failures: 2,
  })));

  type Handler = (p: Record<string, string>, q: URLSearchParams, body: any, who: Caller) => Reply;
  const table: [method: string, pattern: string, permission: string | null, run: Handler][] = [];
  const on = (method: string, pattern: string, permission: string | null, run: Handler) => { table.push([method, pattern, permission, run]); };

  // ---- dependencies
  on("GET", "/dependencies/projects", "dependencies.read", (_, q) =>
    page(PROJECTS.filter((p) => (!has(q, "q") || p.name.includes(q.get("q")!)) && (!has(q, "asset") || p.asset_id === q.get("asset"))), q));
  on("GET", "/dependencies/projects/:uuid", "dependencies.read", (p) => { const f = PROJECTS.find((x) => x.uuid === p.uuid); return f ? ok(f) : notFound(); });
  on("GET", "/dependencies/projects/:uuid/components", "dependencies.read", (p, q) => (p.uuid === PROJECTS[0]!.uuid ? page(COMPONENTS, q) : PROJECTS.some((x) => x.uuid === p.uuid) ? page([], q) : notFound()));
  on("GET", "/dependencies/projects/:uuid/vulnerabilities", "dependencies.read", (p, q) => {
    if (!PROJECTS.some((x) => x.uuid === p.uuid)) return notFound();
    const severity = has(q, "severity");
    if (severity && ![...SEVERITIES, "unassigned"].includes(severity)) return fail(422, "VALIDATION_ERROR", "Invalid filter", bad("severity", "unknown value"));
    return page(p.uuid === PROJECTS[0]!.uuid ? VULNS.filter((v) => !severity || v.vulnerability.severity === severity) : [], q);
  });

  // ---- schedules
  on("GET", "/schedules", "schedules.read", (_, q) => {
    const decision = has(q, "decision");
    if (decision && !["run", "wait", "skip"].includes(decision)) return fail(422, "VALIDATION_ERROR", "Invalid filter", bad("decision", "unknown value"));
    return page(scheduleRows().filter((e) => (!has(q, "asset") || e.asset_id === q.get("asset")) && (!has(q, "tool") || e.tool === q.get("tool")) && (!decision || e.decision === decision)), q);
  });
  on("GET", "/schedules/due", "schedules.read", (_, q) => page(scheduleRows().filter((e) => e.decision === "run"), q));
  on("PATCH", "/schedules/:asset/:tool", "schedules.manage", (p, _q, body, who) => {
    const row = scheduleRows().find((e) => e.asset_id === p.asset && e.tool === p.tool);
    if (!row) return notFound();
    if (!isObject(body) || Object.keys(body).some((k) => k !== "every") || !("every" in body)) return fail(422, "VALIDATION_ERROR", "Invalid body", bad("every", "required"));
    if (body.every !== null && (typeof body.every !== "string" || !/^[1-9]\d*[mhd]$/.test(body.every))) return fail(422, "VALIDATION_ERROR", "Invalid cadence", bad("every", "use a duration like 30m, 12h or 7d"));
    if (body.every === null) overrides.delete(`${p.asset}/${p.tool}`); else overrides.set(`${p.asset}/${p.tool}`, body.every as string);
    record(who, "schedules.update", "schedule", `${p.asset}/${p.tool}`);
    return ok(assets.find((a) => a.id === p.asset)); // the contract answers with the edited asset
  });

  // ---- monitoring
  on("GET", "/monitoring/summary", "monitoring.read", (_p, _q, _b, who) => {
    const body: MonitoringSummary = who.username === "partial"
      ? { agents: null, vulnerabilities: { critical: 1, high: 1, medium: 0, low: 1 } }
      : { agents: { total: 3, active: 1, disconnected: 1 }, vulnerabilities: { critical: 1, high: 1, medium: 0, low: 1 } };
    return who.username === "partial" ? ok(body, { partial: true, sources: { wazuh: { status: "unavailable", error: "Mock: agent API timeout" } } }) : ok(body);
  });
  on("GET", "/monitoring/agents", "monitoring.read", (_, q) => page(AGENTS, q));
  on("GET", "/monitoring/vulnerabilities", "monitoring.read", (_, q) => {
    const severity = has(q, "severity");
    if (severity && !SEVERITIES.includes(severity)) return fail(422, "VALIDATION_ERROR", "Invalid filter", bad("severity", "unknown value"));
    return page(WAZUH.filter((v) => (!severity || v.severity === severity) && (!has(q, "agent") || v.agent_id === q.get("agent"))), q);
  });

  // ---- reports and commands
  on("GET", "/reports", "reports.read", (_, q) => page(reports, q));
  on("GET", "/reports/:id", "reports.read", (p) => { const f = reports.find((r) => r.id === p.id); return f ? ok(f) : notFound(); });
  on("GET", "/reports/:id/download", "reports.download", (p) => {
    const f = reports.find((r) => r.id === p.id);
    return f ? { status: 200, body: null, file: f.format === "pdf" ? { type: "application/pdf", text: "%PDF-1.4 mock" } : { type: "text/html", text: "<p>mock report</p>" } } : notFound();
  });
  on("POST", "/reports", "reports.generate", (_p, _q, body, who) => {
    const allowed = ["period", "lang", "as_of", "sample", "html_only"];
    if (!isObject(body) || Object.keys(body).some((k) => !allowed.includes(k))) return fail(422, "VALIDATION_ERROR", "Invalid body", bad("body", "unknown field"));
    if (body.period !== undefined && !["quarter", "month", "90d"].includes(String(body.period))) return fail(422, "VALIDATION_ERROR", "Invalid period", bad("period", "unknown value"));
    if (body.lang !== undefined && !["en", "fr", "both"].includes(String(body.lang))) return fail(422, "VALIDATION_ERROR", "Invalid language", bad("lang", "unknown value"));
    if (body.as_of !== undefined && !/^\d{4}-\d{2}-\d{2}$/.test(String(body.as_of))) return fail(422, "VALIDATION_ERROR", "Invalid date", bad("as_of", "use YYYY-MM-DD"));
    if (open((r) => r.run.command_id === "report")) return fail(409, "CONFLICT", "A report is already being generated");
    const file: ReportFile = { id: next("report-new"), period_kind: (body.period as ReportFile["period_kind"]) ?? "quarter", period_start: "2026-10-01", period_end: "2026-12-31",
      language: body.lang === "fr" ? "fr" : "en", format: body.html_only ? "html" : "pdf", size_bytes: 150000, created_at: AT, sample: body.sample === true };
    const run = newRun(who, "report", { report: file });
    record(who, "reports.generate", "report", run.id);
    return reply(202, run);
  });
  on("GET", "/commands", "commands.read", () => ok(COMMANDS));
  on("GET", "/commands/runs/:id", "commands.read", (p) => { const r = advance(p.id); return r ? ok(r) : notFound(); });
  on("GET", "/commands/:id", "commands.read", (p) => { const c = COMMANDS.find((x) => x.id === p.id); return c ? ok(c) : notFound(); });
  on("POST", "/commands/:id/execute", "commands.read", (p, _q, body, who) => {
    const def = COMMANDS.find((c) => c.id === p.id);
    if (!def) return notFound();
    if (!who.permissions.includes(def.permission)) return fail(403, "FORBIDDEN", "Missing permission", [{ permission: def.permission }]);
    const given = isObject(body) && isObject(body.parameters) ? body.parameters : body === undefined || (isObject(body) && Object.keys(body).length === 0) ? {} : null;
    if (given === null || (isObject(body) && Object.keys(body).some((k) => k !== "parameters"))) return fail(422, "VALIDATION_ERROR", "Invalid body", bad("body", "unknown field"));
    for (const name of Object.keys(given)) if (!def.parameters.some((x) => x.name === name)) return fail(422, "VALIDATION_ERROR", "Unknown parameter", bad(name, "not accepted by this command"));
    for (const param of def.parameters) {
      const value = given[param.name];
      if (value === undefined) { if (param.required) return fail(422, "VALIDATION_ERROR", "Missing parameter", bad(param.name, "required")); continue; }
      const good = param.type === "integer" ? Number.isInteger(value) : param.type === "boolean" ? typeof value === "boolean" : param.type === "enum" ? param.values?.includes(String(value)) : typeof value === "string";
      if (!good) return fail(422, "VALIDATION_ERROR", "Invalid parameter", bad(param.name, `expected ${param.type}`));
    }
    if (UNAVAILABLE_COMMANDS.includes(def.id)) return fail(501, "FEATURE_DISABLED", "This command is not available: its credential is not configured on the server.");
    if (def.single_flight && open((r) => r.run.command_id === def.id)) return fail(409, "CONFLICT", "This command is already running");
    const run = newRun(who, def.id, { single: def.single_flight });
    record(who, "commands.execute", "command", def.id);
    return reply(202, run);
  });

  // ---- users, roles, permissions, settings, audit, integrations, sessions
  const userPatch = (u: User, body: unknown): Reply | null => {
    if (!isObject(body) || Object.keys(body).some((k) => !["display_name", "roles", "active"].includes(k))) return fail(422, "VALIDATION_ERROR", "Invalid body", bad("body", "unknown field"));
    if (body.display_name !== undefined && (typeof body.display_name !== "string" || !body.display_name.trim())) return fail(422, "VALIDATION_ERROR", "Invalid name", bad("display_name", "required"));
    if (body.roles !== undefined && (!isStrings(body.roles) || (body.roles as string[]).some((r) => !roles.some((x) => x.name === r)))) return fail(422, "VALIDATION_ERROR", "Unknown role", bad("roles", "unknown role"));
    if (body.active !== undefined && typeof body.active !== "boolean") return fail(422, "VALIDATION_ERROR", "Invalid value", bad("active", "must be true or false"));
    Object.assign(u, body);
    return null;
  };
  on("GET", "/users", "users.read", (_, q) => {
    const rows = users.filter((u) => (!has(q, "q") || u.username.includes(q.get("q")!) || u.display_name.toLowerCase().includes(q.get("q")!.toLowerCase())) &&
      (!has(q, "active") || String(u.active) === q.get("active")) && (!has(q, "role") || u.roles.includes(q.get("role")!)));
    return page(rows, q);
  });
  on("POST", "/users", "users.manage", (_p, _q, body, who) => {
    const keys = ["username", "display_name", "initial_password", "roles"];
    if (!isObject(body) || Object.keys(body).some((k) => !keys.includes(k)) || keys.some((k) => !(k in body))) return fail(422, "VALIDATION_ERROR", "Invalid body", bad("body", "all four fields are required, no others"));
    if (typeof body.username !== "string" || !body.username.trim()) return fail(422, "VALIDATION_ERROR", "Invalid username", bad("username", "required"));
    if (typeof body.initial_password !== "string" || body.initial_password.length < settings.password_min_length) return fail(422, "VALIDATION_ERROR", "Password too short", bad("initial_password", `at least ${settings.password_min_length} characters`));
    if (users.some((u) => u.username === body.username)) return fail(409, "CONFLICT", "That username is taken");
    const user: User = { id: next("u"), username: body.username, display_name: String(body.display_name), active: true, mfa_enabled: false, roles: [], created_at: AT, last_login_at: null };
    const problem = userPatch(user, { roles: body.roles });
    if (problem) return problem;
    users.push(user);
    record(who, "users.create", "user", user.id);
    return reply(201, user);
  });
  on("GET", "/users/:id", "users.read", (p) => { const u = users.find((x) => x.id === p.id); return u ? ok(u) : notFound(); });
  on("PATCH", "/users/:id", "users.manage", (p, _q, body, who) => {
    const u = users.find((x) => x.id === p.id);
    if (!u) return notFound();
    const problem = userPatch(u, body);
    if (problem) return problem;
    record(who, "users.update", "user", u.id);
    return ok(u);
  });
  on("POST", "/users/:id/disable", "users.manage", (p, _q, _b, who) => {
    const u = users.find((x) => x.id === p.id);
    if (!u) return notFound();
    u.active = false; sessionsOf.delete(u.id);
    record(who, "users.disable", "user", u.id);
    return ok(u);
  });
  on("POST", "/users/:id/mfa/reset", "users.manage", (p, _q, _b, who) => {
    const u = users.find((x) => x.id === p.id);
    if (!u) return notFound();
    u.mfa_enabled = false;
    record(who, "users.mfa_reset", "user", u.id);
    return { status: 204, body: null };
  });
  on("GET", "/users/:id/sessions", "users.read", (p) => (users.some((x) => x.id === p.id) ? ok(sessionsOf.get(p.id!) ?? []) : notFound()));
  on("DELETE", "/users/:id/sessions/:sid", "users.manage", (p, _q, _b, who) => {
    const list = sessionsOf.get(p.id!);
    if (!users.some((x) => x.id === p.id) || !list?.some((s) => s.id === p.sid)) return notFound();
    sessionsOf.set(p.id!, list.filter((s) => s.id !== p.sid));
    record(who, "sessions.revoke", "session", p.sid!);
    return { status: 204, body: null };
  });

  on("GET", "/roles", "roles.read", () => ok(roles));
  on("GET", "/permissions", "roles.read", () => ok(PERMISSION_IDS.map((id): Permission => RESERVED_PERMISSIONS.includes(id) ? { id, status: "reserved", note: "Mock: not offered in this version" } : { id, status: "active" })));
  const roleWrite = (role: Role | null, body: unknown): Reply | Role => {
    if (!isObject(body) || Object.keys(body).some((k) => !["name", "description", "permissions"].includes(k)) || typeof body.name !== "string" || !body.name.trim() || !isStrings(body.permissions)) return fail(422, "VALIDATION_ERROR", "Invalid body", bad("body", "name and permissions are required"));
    const unknown = (body.permissions as string[]).filter((x) => !ACTIVE_PERMISSIONS.includes(x));
    if (unknown.length) return fail(422, "VALIDATION_ERROR", "Permission not available", bad("permissions", `not grantable: ${unknown.join(", ")}`));
    if (role?.system && body.name !== role.name) return fail(422, "VALIDATION_ERROR", "System roles keep their name", bad("name", "cannot be changed"));
    if (roles.some((r) => r !== role && r.name === body.name)) return fail(409, "CONFLICT", "A role with that name exists");
    return { id: role?.id ?? next("role"), name: body.name.trim(), description: typeof body.description === "string" ? body.description : "", permissions: body.permissions as string[], system: role?.system ?? false };
  };
  on("POST", "/roles", "roles.manage", (_p, _q, body, who) => {
    const made = roleWrite(null, body);
    if ("status" in made) return made;
    roles.push(made); record(who, "roles.create", "role", made.id);
    return reply(201, made);
  });
  on("PATCH", "/roles/:id", "roles.manage", (p, _q, body, who) => {
    const index = roles.findIndex((r) => r.id === p.id);
    if (index < 0) return notFound();
    const made = roleWrite(roles[index]!, body);
    if ("status" in made) return made;
    roles[index] = made; record(who, "roles.update", "role", made.id);
    return ok(made);
  });

  on("GET", "/settings", "settings.read", () => ok(settings));
  on("PATCH", "/settings", "settings.manage", (_p, _q, body, who) => {
    const keys = ["session_idle_minutes", "session_absolute_hours", "mfa_required", "password_min_length", "lockout_threshold", "lockout_minutes", "audit_retention_days"];
    if (!isObject(body) || Object.keys(body).some((k) => !keys.includes(k))) return fail(422, "VALIDATION_ERROR", "Invalid body", bad("body", "unknown field"));
    for (const [k, v] of Object.entries(body)) {
      const min = k === "audit_retention_days" ? 90 : 1;
      const max = k === "audit_retention_days" ? 3650 : Infinity;
      if (k === "mfa_required" ? typeof v !== "boolean" : !Number.isInteger(v) || (v as number) < min || (v as number) > max) return fail(422, "VALIDATION_ERROR", "Invalid value", bad(k, k === "mfa_required" ? "must be true or false" : `must be a whole number from ${min}${max === Infinity ? " up" : ` to ${max}`}`));
    }
    Object.assign(settings, body);
    record(who, "settings.update", "settings", null);
    return ok(settings);
  });

  on("GET", "/audit", "audit.read", (_, q) => {
    const outcome = has(q, "outcome");
    if (outcome && !["success", "failure", "denied"].includes(outcome)) return fail(422, "VALIDATION_ERROR", "Invalid filter", bad("outcome", "unknown value"));
    for (const key of ["from", "to"]) if (has(q, key) && Number.isNaN(Date.parse(q.get(key)!))) return fail(422, "VALIDATION_ERROR", "Invalid date", bad(key, "use a UTC date-time"));
    const rows = audit.filter((e) => (!has(q, "actor_id") || e.actor_id === q.get("actor_id")) && (!has(q, "action") || e.action === q.get("action")) &&
      (!has(q, "resource_type") || e.resource_type === q.get("resource_type")) && (!outcome || e.outcome === outcome) &&
      (!has(q, "from") || e.occurred_at >= q.get("from")!) && (!has(q, "to") || e.occurred_at <= q.get("to")!));
    return page(q.get("sort") === "occurred_at" ? rows : [...rows].reverse(), q);
  });

  on("GET", "/integrations", "integrations.read", () => ok(integrations));
  on("POST", "/integrations/:id/check", "integrations.read", (p, _q, _b, who) => {
    const found = integrations.find((i) => i.id === p.id);
    if (!found) return notFound();
    found.checked_at = "2026-12-06T09:00:00Z";
    record(who, "integrations.check", "integration", found.id);
    return ok(found);
  });

  on("GET", "/auth/sessions", null, () => ok(own));
  on("DELETE", "/auth/sessions/:sid", null, (p) => {
    const found = own.find((s) => s.id === p.sid);
    if (!found || found.current) return notFound();
    own.splice(own.indexOf(found), 1);
    return { status: 204, body: null };
  });

  // ---- asset writes (reads stay in mockApi)
  const assetOf = (id: string) => assets.find((a) => a.id === id);
  on("POST", "/assets", "assets.manage", (_p, _q, body, who) => {
    const text = ["prod_url", "preprod_url", "repo", "repo_ref", "wazuh_agent"];
    const lists = ["images", "hosts", "servers", "scans"];
    const known = ["name", "kind", "criticality", ...text, ...lists];
    if (!isObject(body) || Object.keys(body).some((k) => !known.includes(k))) return fail(422, "VALIDATION_ERROR", "Invalid body", bad("body", "unknown field"));
    if (typeof body.name !== "string" || !body.name.trim()) return fail(422, "VALIDATION_ERROR", "Invalid name", bad("name", "required"));
    if (!["app", "server"].includes(String(body.kind))) return fail(422, "VALIDATION_ERROR", "Invalid kind", bad("kind", "app or server"));
    if (!(String(body.criticality) in WEIGHT)) return fail(422, "VALIDATION_ERROR", "Invalid criticality", bad("criticality", "unknown value"));
    for (const k of text) if (body[k] !== undefined && typeof body[k] !== "string") return fail(422, "VALIDATION_ERROR", "Invalid value", bad(k, "must be text"));
    for (const k of lists) if (body[k] !== undefined && !isStrings(body[k])) return fail(422, "VALIDATION_ERROR", "Invalid value", bad(k, "must be a list of text"));
    const name = body.name.trim();
    if (assets.some((a) => a.id === name)) return fail(409, "CONFLICT", "An asset with that name exists");
    const list = (k: string) => (body[k] as string[] | undefined) ?? [];
    const unknownTool = list("scans").find((t) => !TOOLS.some((x) => x.tool === t));
    if (unknownTool) return fail(422, "VALIDATION_ERROR", "Unknown tool", bad("scans", `not a scanner: ${unknownTool}`));
    const created: Asset = {
      id: name, external_id: next("ext"), name, type: body.kind === "server" ? "server" : "application", kind: body.kind as Asset["kind"],
      product_type: body.kind === "server" ? "Servers" : "Applications", criticality: String(body.criticality), criticality_weight: WEIGHT[String(body.criticality)]!,
      tags: list("scans").map((t) => `scan:${t}`), targets: { prod_url: (body.prod_url as string) ?? null, preprod_url: (body.preprod_url as string) ?? null, repo: (body.repo as string) ?? null,
        repo_ref: (body.repo_ref as string) ?? "main", images: list("images"), hosts: list("hosts"), servers: list("servers"), wazuh_agents: body.wazuh_agent ? [String(body.wazuh_agent)] : [] },
      tool_options: {}, has_credential: false, status: "active", environments: ["production"], schedule: [], authorization: null, errors: [], warnings: [],
      last_scan_at: null, next_scan_at: null, source: "defectdojo", synced_at: AT,
    };
    assets.push(created);
    record(who, "assets.create", "asset", created.id);
    return reply(201, created);
  });
  on("POST", "/assets/sync", "assets.manage", (_p, _q, _b, who) => reply(202, newRun(who, "assets-sync")));
  on("PATCH", "/assets/:id", "assets.manage", (p, _q, body, who) => {
    const a = assetOf(p.id!);
    if (!a) return notFound();
    const text = ["prod_url", "preprod_url", "repo", "repo_ref", "wazuh_agent", "criticality"];
    const lists = ["add_images", "remove_images", "add_hosts", "remove_hosts", "add_servers", "remove_servers"];
    if (!isObject(body) || Object.keys(body).some((k) => ![...text, ...lists, "cadence"].includes(k))) return fail(422, "VALIDATION_ERROR", "Invalid body", bad("body", "unknown field"));
    for (const k of text) if (body[k] !== undefined && (typeof body[k] !== "string" || !String(body[k]).trim())) return fail(422, "VALIDATION_ERROR", "Invalid value", bad(k, "must not be empty"));
    for (const k of lists) if (body[k] !== undefined && !isStrings(body[k])) return fail(422, "VALIDATION_ERROR", "Invalid value", bad(k, "must be a list of text"));
    if (body.criticality !== undefined && !(String(body.criticality) in WEIGHT)) return fail(422, "VALIDATION_ERROR", "Invalid criticality", bad("criticality", "unknown value"));
    for (const k of ["prod_url", "preprod_url", "repo", "repo_ref"] as const) if (body[k] !== undefined) a.targets[k] = String(body[k]);
    if (body.wazuh_agent !== undefined) a.targets.wazuh_agents = [...new Set([...a.targets.wazuh_agents, String(body.wazuh_agent)])];
    if (body.criticality !== undefined) { a.criticality = String(body.criticality); a.criticality_weight = WEIGHT[a.criticality]!; }
    for (const kind of ["images", "hosts", "servers"] as const) {
      const add = (body[`add_${kind}`] as string[] | undefined) ?? [];
      const remove = (body[`remove_${kind}`] as string[] | undefined) ?? [];
      a.targets[kind] = [...new Set([...a.targets[kind], ...add])].filter((x) => !remove.includes(x));
    }
    a.synced_at = "2026-12-06T09:00:00Z";
    record(who, "assets.update", "asset", a.id);
    return ok(a);
  });
  const setPaused = (paused: boolean): Handler => (p, _q, _b, who) => {
    const a = assetOf(p.id!);
    if (!a) return notFound();
    a.status = paused ? "paused" : "active";
    a.tags = paused ? [...new Set([...a.tags, "scan:off"])] : a.tags.filter((t) => t !== "scan:off");
    record(who, paused ? "assets.pause" : "assets.resume", "asset", a.id);
    return ok(a);
  };
  on("POST", "/assets/:id/pause", "assets.manage", setPaused(true));
  on("POST", "/assets/:id/resume", "assets.manage", setPaused(false));
  on("PUT", "/assets/:id/scans", "assets.manage", (p, _q, body, who) => {
    const a = assetOf(p.id!);
    if (!a) return notFound();
    if (!isObject(body) || Object.keys(body).some((k) => !["add", "remove"].includes(k)) || (body.add !== undefined && !isStrings(body.add)) || (body.remove !== undefined && !isStrings(body.remove))) return fail(422, "VALIDATION_ERROR", "Invalid body", bad("body", "add and remove must be lists of text"));
    const names = [...((body.add as string[]) ?? []), ...((body.remove as string[]) ?? [])];
    const unknown = names.find((t) => !TOOLS.some((x) => x.tool === t));
    if (unknown) return fail(422, "VALIDATION_ERROR", "Unknown tool", bad("add", `not a scanner: ${unknown}`));
    a.tags = [...new Set([...a.tags, ...((body.add as string[]) ?? []).map((t) => `scan:${t}`)])].filter((t) => !((body.remove as string[]) ?? []).some((r) => t === `scan:${r}`));
    record(who, "assets.scan_tags", "asset", a.id);
    return ok(a);
  });

  const compile = (pattern: string) => new RegExp(`^${pattern.replace(/:(\w+)/g, "(?<$1>[^/]+)")}$`);
  const compiled = table.map(([method, pattern, permission, run]) => ({ method, regex: compile(pattern), permission, run }));

  /** Answers a request, or returns undefined when the path is not one of these routes. */
  return function handle(method: string, path: string, query: URLSearchParams, body: unknown, who: Caller): Reply | undefined {
    const hits = compiled.filter((r) => r.regex.test(path));
    if (hits.length === 0) return undefined;
    const route = hits.find((r) => r.method === method);
    if (!route) return undefined;
    if (route.permission && !who.permissions.includes(route.permission)) return fail(403, "FORBIDDEN", "Missing permission");
    const params = Object.fromEntries(Object.entries(route.regex.exec(path)!.groups ?? {}).map(([k, v]) => [k, decodeURIComponent(v!)]));
    return route.run(params, query, body, who);
  };
}

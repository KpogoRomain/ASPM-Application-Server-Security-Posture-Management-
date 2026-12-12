// DEVELOPMENT AND TEST ONLY. Invented accounts; any non-empty password is accepted.
import type { ApiErrorCode } from "../api/errors";
import { PERMISSION_IDS, RESERVED_PERMISSIONS, type PermissionId } from "../auth/permissions.gen";
import type { Asset, Finding, LoginState, Me } from "../types/schemas";
import { ASSETS, FINDINGS, INTEGRATIONS, SUMMARY } from "./data";
import { createAdminMock } from "./adminMock";
import { createScanMock } from "./scanMock";

export const MOCK_CSRF = "mock-csrf-value";
export const MOCK_CODE = "123456";

const READ = ["dashboard.read", "assets.read", "findings.read", "dependencies.read", "scans.read",
  "schedules.read", "monitoring.read", "reports.read"];
const ACTIVE: string[] = PERMISSION_IDS.filter((id) => !RESERVED_PERMISSIONS.includes(id));

const user = (first: LoginState, role: string, permissions: string[]) => ({ first, role, permissions });
const USERS: Record<string, ReturnType<typeof user>> = {
  admin: user("authenticated", "administrator", ACTIVE),
  viewer: user("authenticated", "viewer", READ),
  partial: user("authenticated", "viewer", READ), // sees an unavailable DefectDojo on the dashboard
  upstream: user("authenticated", "viewer", READ), // the asset cache answers 502
  operator: user("authenticated", "operator", [...READ, "scans.launch", "reports.generate", "reports.download", "commands.read"]),
  mfa: user("mfa_required", "viewer", READ),
  enroll: user("mfa_enrollment_required", "viewer", READ),
  expired: user("password_change_required", "viewer", READ),
};

export interface MockRequest { method: string; path: string; query?: URLSearchParams; body?: any; csrf?: string | null; lastEventId?: string | null }
export interface MockResponse {
  status: number; body: unknown;
  /** Server-Sent Events text, for the job event stream. */ sse?: string;
  /** A file answer (report download). */ file?: { type: string; text: string };
}

const SORT_RANK: Record<string, number> = { info: 1, low: 2, medium: 3, high: 4, critical: 5 };

function sorted<T extends object>(rows: T[], sort: string | null): T[] {
  if (!sort) return rows;
  const key = sort.replace(/^-/, "");
  const value = (row: T): string | number => {
    const v = (row as Record<string, unknown>)[key];
    return key === "severity" ? SORT_RANK[String(v)] ?? 0 : typeof v === "number" ? v : String(v ?? "~");
  };
  const result = [...rows].sort((a, b) => (value(a) < value(b) ? -1 : value(a) > value(b) ? 1 : 0));
  return sort.startsWith("-") ? result.reverse() : result;
}

const contains = (text: string, needle: string | null) => !needle || text.toLowerCase().includes(needle.toLowerCase());
const equals = (value: unknown, wanted: string | null) => !wanted || String(value) === wanted;

export function createMockApi() {
  let session: { username: string; state: LoginState } | null = null;
  let bootstrapped = false;
  let counter = 0;
  const assets: Asset[] = structuredClone(ASSETS); // writes change this copy only, never the shared sample data
  const scansMock = createScanMock(assets);

  const requestId = () => `mock-${++counter}`;
  const ok = (data: unknown, meta: object = {}): MockResponse => ({ status: 200, body: { data, meta: { request_id: requestId(), ...meta } } });
  const fail = (status: number, code: ApiErrorCode, message: string, details: object[] = []): MockResponse =>
    ({ status, body: { error: { code, message, details, request_id: requestId() } } });
  const unauthenticated = () => fail(401, "UNAUTHENTICATED", "Not signed in");
  const notFound = () => fail(404, "NOT_FOUND", "Not found");

  function page<T>(rows: T[], query: URLSearchParams): MockResponse {
    const number = Number(query.get("page") ?? 1);
    const size = Number(query.get("page_size") ?? 25);
    return ok(rows.slice((number - 1) * size, number * size), { page: number, page_size: size, total: rows.length });
  }

  const admin = createAdminMock(assets, { ok, fail, page, notFound, reply: (status, data) => ({ status, body: { data, meta: { request_id: requestId() } } }) });

  function read(path: string, query: URLSearchParams, lastEventId?: string | null): MockResponse {
    const { permissions } = USERS[session!.username]!;
    const guard = (id: PermissionId, answer: () => MockResponse) =>
      permissions.includes(id) ? answer() : fail(403, "FORBIDDEN", "Missing permission");
    const [, root, id, sub] = path.split("/").map(decodeURIComponent);
    const q = (key: string) => query.get(key);

    if (path === "/system/info") return guard("dashboard.read", () => ok({
      api_version: "mock", contract_version: "1.2.6", orchestrator_schema_version: 3, timezone: "Africa/Lome",
      features: { scan_cancel: false, findings_triage: false, reports_send: false },
    }));
    if (path === "/dashboard/summary") return guard("dashboard.read", () => {
      if (session!.username !== "partial") return ok(SUMMARY, { aggregation: "unique_cve_per_asset" });
      const integrations = INTEGRATIONS.map((i) => (i.id === "defectdojo" ? { ...i, status: "fail" as const, detail: "Mock: timeout" } : i));
      return ok({ ...SUMMARY, findings: null, integrations }, { // contract 1.2.1: findings is null, never zeros
        aggregation: "unique_cve_per_asset", partial: true,
        sources: { defectdojo: { status: "unavailable", error: "Mock: timeout" }, dependency_track: { status: "ok" } },
      });
    });
    if (root === "assets" && session!.username === "upstream" && sub !== "findings") {
      return guard("assets.read", () => fail(502, "UPSTREAM_UNAVAILABLE", "DefectDojo is unavailable", [{ source: "defectdojo" }]));
    }
    if (root === "assets") {
      if (!id) return guard("assets.read", () => page(sorted<Asset>(assets.filter((a) =>
        contains(a.name, q("q")) && equals(a.status, q("status")) && equals(a.type, q("type")) && equals(a.criticality, q("criticality"))), q("sort") ?? "name"), query));
      const found = assets.find((a) => a.id === id);
      if (!sub) return guard("assets.read", () => (found ? ok(found) : notFound()));
      if (sub === "scans") return guard("scans.read", () => (found ? page(scansMock.all().filter((s) => s.asset_id === id), query) : notFound()));
      if (sub === "findings") return guard("findings.read", () => (found ? page(FINDINGS.filter((f) => f.asset.id === id), query) : notFound()));
    }
    if (root === "findings" && !sub) {
      if (!id) return guard("findings.read", () => page(sorted<Finding>(FINDINGS.filter((f) =>
        contains(f.title, q("q")) && equals(f.asset.id, q("asset")) && equals(f.priority, q("priority")) &&
        equals(f.severity, q("severity")) && equals(f.status, q("status")) && equals(f.origin, q("origin")) &&
        equals(f.environment, q("environment")) && equals(f.known_exploited, q("kev")) &&
        (!q("cve") || f.cve.includes(q("cve")!))).sort((a, b) => (q("sort") ? 0 : (a.priority ?? "~").localeCompare(b.priority ?? "~") || (b.epss_score ?? -1) - (a.epss_score ?? -1))), q("sort")), query));
      const found = FINDINGS.find((f) => f.id === id);
      return guard("findings.read", () => (found ? ok(found) : notFound()));
    }
    if (root === "scans" && id === "tools" && !sub) return guard("scans.read", () => ok(scansMock.tools()));
    if (root === "scans") {
      if (!id) {
        const rows = scansMock.all().filter((s) => equals(s.asset_id, q("asset")) && equals(s.scanner, q("scanner")) && equals(s.status, q("status")) && equals(s.trigger, q("trigger")));
        return guard("scans.read", () => page(sorted(rows, q("sort") ?? "-requested_at"), query));
      }
      const found = scansMock.get(id);
      if (!sub) return guard("scans.read", () => (found ? ok(found) : notFound()));
      if (sub === "logs") {
        return guard("scans.read", () => {
          const offset = Number(q("offset") ?? 0);
          const result = Number.isInteger(offset) && offset >= 0 ? scansMock.log(id, offset) : undefined;
          if (!result) return notFound();
          if ("error" in result) return fail(result.status, result.error.code, result.error.message, result.error.details);
          return ok(result.chunk);
        });
      }
    }
    if (root === "jobs" && sub === "events") {
      return guard("scans.read", () => {
        const text = scansMock.events(id!, lastEventId ?? null);
        return text === undefined ? notFound() : { status: 200, body: null, sse: text };
      });
    }
    return notFound();
  }

  return function handle({ method, path, query = new URLSearchParams(), body, csrf, lastEventId }: MockRequest): MockResponse {
    if (method !== "GET" && csrf !== MOCK_CSRF) return fail(403, "FORBIDDEN", "CSRF check failed", [{ reason: "csrf" }]);
    const route = `${method} ${path}`;
    if (route === "POST /auth/login") {
      const account = Object.hasOwn(USERS, body?.username) ? USERS[body.username] : undefined;
      if (!account || !body?.password) return unauthenticated();
      session = { username: body.username, state: account.first };
      return ok({ state: account.first });
    }
    if (route === "POST /setup/bootstrap") {
      if (bootstrapped) return notFound();
      // The server requires the setup token by default.
      const token = (body as { setup_token?: unknown } | undefined)?.setup_token;
      if (typeof token !== "string" || !token) return fail(422, "VALIDATION_ERROR", "Invalid input", [{ field: "setup_token", message: "required" }]);
      bootstrapped = true;
      return ok({ state: "authenticated" });
    }
    if (!session) return unauthenticated();
    const advance = () => { session!.state = "authenticated"; return ok({ state: "authenticated" }); };
    const badCode = () => fail(422, "VALIDATION_ERROR", "Invalid code");
    switch (route) {
      case "GET /auth/me": {
        const account = USERS[session.username]!;
        const full = session.state === "authenticated";
        const me: Me = {
          id: `mock-user-${session.username}`, username: session.username, display_name: `Mock ${session.username}`,
          active: true, mfa_enabled: session.username === "mfa", roles: full ? [account.role] : [],
          permissions: full ? account.permissions : [], state: session.state, session_expires_at: "2099-01-01T00:00:00Z",
        };
        return ok(me);
      }
      case "POST /auth/logout":
        session = null;
        return { status: 204, body: null };
      case "POST /auth/mfa/verify":
        return body?.code !== MOCK_CODE && !body?.recovery_code ? badCode() : advance();
      case "POST /auth/mfa/enroll/start":
        return ok({
          otpauth_uri: "otpauth://totp/mock", secret_b32: "MOCKMOCKMOCKMOCK",
          qr_svg: '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><rect width="5" height="5"/></svg>',
        });
      case "POST /auth/mfa/enroll/confirm":
        if (body?.code !== MOCK_CODE) return badCode();
        advance();
        return ok({ recovery_codes: ["MOCK-0001", "MOCK-0002", "MOCK-0003", "MOCK-0004"] });
      case "POST /auth/password/change":
        if (!body?.current_password || !body?.new_password) return fail(422, "VALIDATION_ERROR", "Both passwords are required");
        return advance();
    }
    if (session.state !== "authenticated") return fail(401, "MFA_REQUIRED", "Sign-in is not complete");
    const upstreamSource = path.startsWith("/dependencies") ? "dependency_track" : path.startsWith("/monitoring") ? "wazuh" : path.startsWith("/schedules") ? "defectdojo" : null;
    if (session.username === "upstream" && upstreamSource) return fail(502, "UPSTREAM_UNAVAILABLE", "An integration is unavailable", [{ source: upstreamSource }]);
    const who = { id: `mock-user-${session.username}`, username: session.username, permissions: USERS[session.username]!.permissions };
    const answered = admin(method, path, query, body, who);
    if (answered) return answered;
    if (route === "POST /scans") {
      if (!USERS[session.username]!.permissions.includes("scans.launch")) return fail(403, "FORBIDDEN", "Missing permission");
      const result = scansMock.request(body, `mock-user-${session.username}`);
      if ("error" in result) return fail(result.status, result.error.code, result.error.message, result.error.details);
      return { status: 202, body: { data: result.scan, meta: { request_id: requestId() } } };
    }
    return method === "GET" ? read(path, query, lastEventId) : notFound();
  };
}

// DEVELOPMENT AND TEST ONLY. Invented scans, events and logs. Validated against openapi.yaml by a test.
import type { ApiErrorCode } from "../api/errors";
import type { Asset, JobEvent, Scan, ScanTool } from "../types/schemas";

const T0 = "2026-12-05T08:00:00Z";
const at = (n: number) => new Date(Date.parse(T0) + n * 1000).toISOString().replace(".000Z", "Z");

export const TOOLS: ScanTool[] = [
  { tool: "nuclei", runner: "docker", profiles: [
    { name: "passive", environment: "production", applies_to: "app" },
    { name: "active", environment: "preproduction", applies_to: "app" }] },
  { tool: "trivy", runner: "docker", profiles: [{ name: "image", environment: "production", applies_to: "app" }] },
  { tool: "zap", runner: "docker", profiles: [{ name: "baseline", environment: "preproduction", applies_to: "app" }] },
];

function scan(over: Partial<Scan>): Scan {
  return {
    id: "run-1", run_id: 1, trigger: "scheduler", asset_id: "mock-billing", scanner: "nuclei", profile: "passive",
    environment: "production", target: "https://app.example.test", requested_by: null, requested_at: at(0),
    status: "completed", stage: "importing", queue_reason: null, progress: null, started_at: at(1), updated_at: at(60),
    finished_at: at(60), attempt: 1, exit_code: 0, error: null, result: { dojo_test_id: "31", findings_total: 3 }, ...over,
  };
}

let seq = 0;
function ev(job: string, n: number, type: string, data: object, sec: number): JobEvent {
  seq += 1;
  return { event_id: `${job}:${n}`, event_type: type, occurred_at: at(sec), job_id: job, sequence: n, data } as unknown as JobEvent;
}

const stage = (job: string, n: number, name: string, sec: number) => ev(job, n, "scan.stage_changed", { stage: name, message: null }, sec);

export function seedScans() {
  const scans: Scan[] = [
    scan({}),
    scan({ id: "run-2", run_id: 2, trigger: "cli", scanner: "trivy", profile: "image", target: "mock/image:1", status: "failed", stage: "importing", exit_code: 1,
      error: { code: "IMPORT_FAILED", message: "Mock: import failed" }, result: { dojo_test_id: null, findings_total: null }, requested_at: at(100), started_at: at(101), finished_at: at(160) }),
    scan({ id: "req-3", run_id: null, trigger: "user", requested_by: "mock-user-operator", status: "queued", stage: "queued", queue_reason: "Mock: another scan holds the gate",
      started_at: null, finished_at: null, exit_code: null, result: { dojo_test_id: null, findings_total: null }, requested_at: at(200), updated_at: at(201) }),
    scan({ id: "run-4", run_id: 4, status: "running", stage: "custom_phase", started_at: at(300), finished_at: null, exit_code: null,
      result: { dojo_test_id: null, findings_total: null }, requested_at: at(300), updated_at: at(310) }),
  ];
  const events: Record<string, JobEvent[]> = {
    "run-1": [stage("run-1", 1, "initializing", 1), stage("run-1", 2, "running", 2), stage("run-1", 3, "importing", 50),
      ev("run-1", 4, "scan.completed", { status: "completed", findings_total: 3, dojo_test_id: "31" }, 60)],
    "run-2": [stage("run-2", 1, "running", 101),
      ev("run-2", 2, "scan.failed", { status: "failed", stage: "importing", error_code: "IMPORT_FAILED", error: "Mock: import failed" }, 160)],
    "req-3": [ev("req-3", 1, "scan.requested", { asset: "mock-billing", scanner: "nuclei", profile: "passive", environment: "production", target: "https://app.example.test" }, 200),
      ev("req-3", 2, "scan.queued", { reason: "Mock: another scan holds the gate" }, 201)],
    "run-4": [],
  };
  return { scans, events };
}

const LOGS: Record<string, string> = {
  "run-1": "[mock] starting nuclei\n[mock] 3 findings\n[mock] done\n".repeat(8),
  "req-3": "",
  "run-4": "[mock] still running\n",
};
const LOG_CHUNK = 120;

export function createScanMock(assets: Asset[]) {
  const { scans, events } = seedScans();
  const created = new Map<string, number>(); // id -> creation time, for scans started in this session
  let next = 5;
  void seq;

  const fail = (status: number, code: ApiErrorCode, message: string, details: object[] = []) => ({ status, error: { code, message, details } });

  /** Scans started here move one step per second. */
  function revealed(id: string): JobEvent[] {
    const all = events[id] ?? [];
    const start = created.get(id);
    if (start === undefined) return all;
    return all.slice(0, 1 + Math.floor((Date.now() - start) / 1000));
  }

  function snapshot(id: string): Scan | undefined {
    const base = scans.find((s) => s.id === id);
    if (!base || !created.has(id)) return base;
    let view = base;
    for (const e of revealed(id)) {
      const d = e.data as Record<string, any>;
      if (e.event_type === "scan.stage_changed") view = { ...view, status: "running", stage: d.stage, started_at: view.started_at ?? e.occurred_at, queue_reason: null };
      if (e.event_type === "scan.completed") view = { ...view, status: "completed", finished_at: e.occurred_at, result: { dojo_test_id: d.dojo_test_id, findings_total: d.findings_total } };
    }
    return view;
  }

  return {
    tools: () => TOOLS,
    all: () => scans.map((s) => snapshot(s.id)!),
    get: snapshot,
    events(id: string, lastEventId: string | null): string | undefined {
      if (!snapshot(id)) return undefined;
      const last = Number(lastEventId ?? 0) || 0;
      return revealed(id).filter((e) => e.sequence > last).map((e) => `id: ${e.sequence}\ndata: ${JSON.stringify(e)}\n\n`).join("");
    },
    log(id: string, offset: number) {
      const s = snapshot(id);
      if (!s) return undefined;
      if (id === "run-2") return fail(404, "NOT_FOUND", "Log purged", [{ reason: "log_purged" }]);
      const text = LOGS[id] ?? "";
      const piece = text.slice(offset, offset + LOG_CHUNK);
      const nextOffset = offset + piece.length;
      return { chunk: { text: piece, next_offset: nextOffset, complete: nextOffset >= text.length && ["completed", "failed", "cancelled"].includes(s.status) } };
    },
    /** Applies the server rules of CONTRACTS-001 section 6.3. */
    request(body: any, requestedBy: string) {
      const known = ["asset_id", "scanner", "profile", "target"];
      const extra = Object.keys(body ?? {}).filter((k) => !known.includes(k));
      if (extra.length || !body?.asset_id || !body?.scanner || !body?.profile) {
        return fail(422, "VALIDATION_ERROR", "Invalid request", extra.map((field) => ({ field, reason: "unknown field" })));
      }
      const policy = (code: string) => fail(422, "SCAN_POLICY_VIOLATION", "Scan policy violation", [{ code }]);
      const asset = assets.find((a) => a.id === body.asset_id);
      if (!asset) return fail(404, "NOT_FOUND", "Asset not found");
      if (asset.status === "paused") return policy("ASSET_PAUSED");
      if (asset.status === "invalid") return policy("ASSET_INVALID");
      const tool = TOOLS.find((t) => t.tool === body.scanner);
      if (!tool) return policy("TOOL_UNKNOWN");
      const profile = tool.profiles.find((p) => p.name === body.profile);
      if (!profile) return policy("PROFILE_NOT_ALLOWED");
      if (["zap", "gvm"].includes(tool.tool)) {
        if (!asset.authorization) return policy("AUTHORIZATION_REQUIRED");
        if (asset.authorization.expires <= new Date().toISOString().slice(0, 10)) return policy("AUTHORIZATION_EXPIRED");
      }
      const t = asset.targets;
      const own = [t.prod_url, t.preprod_url, t.repo, ...t.images, ...t.hosts, ...t.servers].filter((x): x is string => !!x);
      if (body.target !== undefined && !own.includes(body.target)) return policy("TARGET_INVALID");
      const target = body.target ?? (profile.environment === "production" ? t.prod_url : t.preprod_url) ?? own[0] ?? "";
      if (scans.some((s) => !["completed", "failed", "cancelled"].includes(snapshot(s.id)!.status) &&
        s.asset_id === asset.id && s.scanner === tool.tool && s.profile === profile.name && s.target === target)) {
        return fail(409, "CONFLICT", "An identical scan is already pending");
      }
      const id = `req-${next++}`;
      const now = Date.now();
      scans.push(scan({ id, run_id: null, trigger: "user", asset_id: asset.id, scanner: tool.tool, profile: profile.name, environment: profile.environment,
        target, requested_by: requestedBy, requested_at: new Date(now).toISOString().replace(/\.\d+Z$/, "Z"), status: "requested", stage: "requested",
        started_at: null, finished_at: null, exit_code: null, result: { dojo_test_id: null, findings_total: null }, updated_at: null }));
      created.set(id, now);
      const stamp = (n: number) => new Date(now + n * 1000).toISOString().replace(/\.\d+Z$/, "Z");
      events[id] = [
        { event_id: `${id}:1`, event_type: "scan.requested", occurred_at: stamp(0), job_id: id, sequence: 1,
          data: { asset: asset.id, scanner: tool.tool, profile: profile.name, environment: profile.environment, target } },
        ...["initializing", "running", "processing", "importing"].map((name, i) => ({
          event_id: `${id}:${i + 2}`, event_type: "scan.stage_changed", occurred_at: stamp(i + 1), job_id: id, sequence: i + 2, data: { stage: name, message: null } })),
        { event_id: `${id}:6`, event_type: "scan.completed", occurred_at: stamp(5), job_id: id, sequence: 6, data: { status: "completed", findings_total: 2, dojo_test_id: "77" } },
      ] as unknown as JobEvent[];
      LOGS[id] = "[mock] scan started\n[mock] finished\n";
      return { scan: snapshot(id)! };
    },
  };
}

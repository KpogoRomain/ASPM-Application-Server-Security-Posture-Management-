import type { ApiError } from "../api/errors";
import type { JobEvent, Scan, ScanRequest } from "../types/schemas";
import { label } from "./format";

export const TERMINAL_STATUSES: readonly Scan["status"][] = ["completed", "failed", "cancelled"];
export const isTerminal = (status: Scan["status"]) => TERMINAL_STATUSES.includes(status);

export const STATUS_TONE = { requested: "neutral", queued: "warn", running: "good", completed: "good", failed: "bad", cancelled: "neutral" } as const;

const KNOWN_STAGES: Record<string, string> = {
  requested: "Requested", queued: "Waiting in the queue", initializing: "Initializing", running: "Running",
  processing: "Processing results", importing: "Importing findings", enriching: "Enriching findings", uploading_sbom: "Uploading the SBOM",
};

/** Unknown stages are opaque labels: shown exactly as the server sent them. */
export const stageText = (stage: string | null) => (stage === null ? "—" : KNOWN_STAGES[stage] ?? stage);

export const SCAN_ERROR_TEXT: Record<string, string> = {
  STEP_FAILED: "A scan step failed.", TIMEOUT: "The scan ran out of time.", INTERRUPTED: "The scan was interrupted, for example by a restart.",
  IMPORT_FAILED: "Importing the results into DefectDojo failed.", UPSTREAM: "A connected service failed.", UNEXPECTED: "An unexpected error stopped the scan.",
  REJECTED: "The daemon rejected the request when it checked it again.", EXPIRED: "The request waited too long and expired.",
};

/** Text for details[0].code of SCAN_POLICY_VIOLATION (errors.json details_codes). */
export const POLICY_TEXT: Record<string, string> = {
  ASSET_INVALID: "This asset has configuration errors and cannot be scanned.",
  ASSET_PAUSED: "Scanning is paused for this asset.",
  TOOL_UNKNOWN: "This scanner is not known.",
  TOOL_NOT_ENABLED: "This scanner is not enabled for the asset.",
  PROFILE_NOT_ALLOWED: "This profile is not allowed for this scanner or asset.",
  TARGET_INVALID: "This target does not belong to the asset.",
  TARGET_REQUIRED: "This scan needs a target. Choose one.",
  AUTHORIZATION_REQUIRED: "ZAP and GVM scans need a written authorization recorded on the asset.",
  AUTHORIZATION_EXPIRED: "The asset's scan authorization has expired.",
};

export function describeLaunchError(error: ApiError): string {
  const code = (error.details[0] as { code?: string } | undefined)?.code;
  switch (error.code) {
    case "SCAN_POLICY_VIOLATION": return (code && POLICY_TEXT[code]) || "The scan request breaks a safety rule.";
    case "CONFLICT": return "An identical scan is already requested or running.";
    case "NOT_FOUND": return "The asset was not found. Refresh the page and try again.";
    case "VALIDATION_ERROR": return "The request was not valid. Check the fields.";
    case "FORBIDDEN": return "You may not launch scans.";
    case "RATE_LIMITED": return `Too many requests.${error.retryAfterSeconds ? ` Try again in ${error.retryAfterSeconds} seconds.` : ""}`;
    default: return error.message;
  }
}

/** Applies one event to a scan snapshot. progress is never touched: it stays null in v1. */
export function applyEvent(scan: Scan, event: JobEvent): Scan {
  switch (event.event_type) {
    case "scan.requested": return { ...scan, status: "requested", stage: "requested", updated_at: event.occurred_at };
    case "scan.queued": return { ...scan, status: "queued", stage: "queued", queue_reason: event.data.reason, updated_at: event.occurred_at };
    case "scan.stage_changed":
      return { ...scan, status: "running", stage: event.data.stage, queue_reason: null, started_at: scan.started_at ?? event.occurred_at, updated_at: event.occurred_at };
    case "scan.completed":
      return { ...scan, status: "completed", finished_at: event.occurred_at, updated_at: event.occurred_at,
        result: { dojo_test_id: event.data.dojo_test_id, findings_total: event.data.findings_total } };
    case "scan.failed": {
      const code = event.data.error_code;
      return { ...scan, status: "failed", stage: event.data.stage ?? scan.stage, finished_at: event.occurred_at, updated_at: event.occurred_at,
        error: code ? { code, message: event.data.error } : scan.error };
    }
    default: return scan;
  }
}

export function mergeEvents(known: JobEvent[], incoming: JobEvent[]): JobEvent[] {
  const bySequence = new Map(known.map((e) => [e.sequence, e]));
  for (const event of incoming) bySequence.set(event.sequence, event);
  return [...bySequence.values()].sort((a, b) => a.sequence - b.sequence);
}

/** A finished snapshot is never overwritten by (older) live events. */
export const foldEvents = (snapshot: Scan, events: JobEvent[]): Scan =>
  isTerminal(snapshot.status) ? snapshot : events.reduce(applyEvent, snapshot);

export function describeEvent(event: JobEvent): string | null {
  switch (event.event_type) {
    case "scan.requested": return `Requested: ${event.data.scanner} (${event.data.profile}) on ${event.data.asset}, ${event.data.environment}`;
    case "scan.queued": return `Queued: ${event.data.reason}`;
    case "scan.stage_changed": return `${stageText(event.data.stage)}${event.data.message ? `: ${event.data.message}` : ""}`;
    case "scan.completed": return `Completed${event.data.findings_total !== null ? `, ${event.data.findings_total} findings` : ""}`;
    case "scan.failed": return `Failed${event.data.error_code ? ` (${label(event.data.error_code.toLowerCase())})` : ""}: ${event.data.error}`;
    default: return null; // log notifications are not shown in the timeline
  }
}

/** The log view keeps the newest output only. */
export const LOG_LIMIT = 1_000_000;
export function appendLog(text: string, add: string): { text: string; trimmed: boolean } {
  const joined = text + add;
  return joined.length > LOG_LIMIT ? { text: joined.slice(-LOG_LIMIT), trimmed: true } : { text: joined, trimmed: false };
}

/** The launch request body: exactly the contract fields, with no environment. */
export function toRequest(values: { asset_id: string; scanner: string; profile: string; target?: string }): ScanRequest {
  const request: ScanRequest = { asset_id: values.asset_id, scanner: values.scanner, profile: values.profile };
  if (values.target) request.target = values.target;
  return request;
}

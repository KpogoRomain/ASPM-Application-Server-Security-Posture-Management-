import { isApiError, TransportError } from "../api/errors";
import type { JobEvent } from "../types/schemas";
import { decodeJobEvent, readEvents } from "./sse";

export type LiveMode = "connecting" | "live" | "reconnecting" | "polling" | "limited" | "ended";

export interface FollowOptions {
  open: (lastEventId: number | null, signal: AbortSignal) => Promise<Response>;
  onEvent: (event: JobEvent) => void;
  onMode: (mode: LiveMode) => void;
  signal: AbortSignal;
  sleep?: (ms: number, signal: AbortSignal) => Promise<void>;
  /** Failures in a row before the page is told to poll instead. */
  pollAfter?: number;
}

export const TERMINAL_EVENTS = ["scan.completed", "scan.failed"];

export function sleepFor(ms: number, signal: AbortSignal) {
  return new Promise<void>((resolve) => {
    if (signal.aborted) return resolve();
    const timer = setTimeout(done, ms);
    function done() { clearTimeout(timer); signal.removeEventListener("abort", done); resolve(); }
    signal.addEventListener("abort", done);
  });
}

/**
 * Follows one scan's event stream. After a dropped connection it reconnects with Last-Event-ID,
 * ignores events it already has, reports "polling" after repeated failures (the page then refreshes
 * the snapshot) and keeps trying to reconnect. Stops at a terminal event, on abort, or when the
 * scan is not visible (NOT_FOUND, FORBIDDEN) or the session is lost.
 */
export async function followEvents(o: FollowOptions): Promise<void> {
  const sleep = o.sleep ?? sleepFor;
  const pollAfter = o.pollAfter ?? 3;
  let last: number | null = null;
  let failures = 0;
  let finished = false;
  o.onMode("connecting");
  while (!o.signal.aborted && !finished) {
    try {
      const response = await o.open(last, o.signal);
      failures = 0;
      o.onMode("live");
      await readEvents(response, (message) => {
        const event = decodeJobEvent(message);
        if (!event || (last !== null && event.sequence <= last)) return;
        last = event.sequence;
        o.onEvent(event);
        if (TERMINAL_EVENTS.includes(event.event_type)) finished = true;
      });
    } catch (error) {
      if (o.signal.aborted) return;
      if (isApiError(error, "RATE_LIMITED")) { // five streams per user: do not hammer the server, the page polls instead
        o.onMode("limited");
        return;
      }
      if (isApiError(error) && ["NOT_FOUND", "FORBIDDEN", "UNAUTHENTICATED", "MFA_REQUIRED", "FEATURE_DISABLED"].includes(error.code)) {
        o.onMode("polling");
        return;
      }
      if (!(error instanceof TransportError) && !isApiError(error) && !(error instanceof TypeError)) throw error;
      failures += 1;
    }
    if (finished) break;
    o.onMode(failures >= pollAfter ? "polling" : "reconnecting");
    await sleep(Math.min(1000 * 2 ** Math.min(failures, 4), 15000), o.signal);
  }
  if (finished) o.onMode("ended");
}

export interface LogChunk { text: string; next_offset: number; complete: boolean }

export interface FollowLogOptions {
  fetchChunk: (offset: number, signal: AbortSignal) => Promise<LogChunk>;
  onChunk: (chunk: LogChunk) => void;
  onProblem: (error: unknown) => void;
  signal: AbortSignal;
  /** True once the scan has finished: the log stops when nothing new arrives after that. */
  settled: () => boolean;
  /** Resolves early when the page learns of new output (scan.log_appended). */
  wake?: (signal: AbortSignal) => Promise<void>;
  sleep?: (ms: number, signal: AbortSignal) => Promise<void>;
  intervalMs?: number;
}

/** Reads a scan log from byte offset 0 forward, using only offsets the server returned. */
export async function followLog(o: FollowLogOptions): Promise<void> {
  const sleep = o.sleep ?? sleepFor;
  let offset = 0;
  while (!o.signal.aborted) {
    let grew = false;
    try {
      const chunk = await o.fetchChunk(offset, o.signal);
      grew = chunk.next_offset > offset || chunk.text.length > 0;
      offset = Math.max(offset, chunk.next_offset);
      o.onChunk(chunk);
      if (chunk.complete) return;
    } catch (error) {
      if (o.signal.aborted) return;
      o.onProblem(error);
      if (isApiError(error, "NOT_FOUND") && (error.details[0] as { reason?: string } | undefined)?.reason === "log_purged") return;
      await sleep(10000, o.signal);
      continue;
    }
    if (grew) continue;
    if (o.settled()) return;
    await Promise.race([sleep(o.intervalMs ?? 3000, o.signal), o.wake?.(o.signal) ?? new Promise(() => undefined)]);
  }
}

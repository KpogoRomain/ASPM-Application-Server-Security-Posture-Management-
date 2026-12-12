import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { useAuth } from "../auth/AuthProvider";
import { followEvents, followLog, type LiveMode } from "../lib/follow";
import { appendLog, mergeEvents } from "../lib/scans";
import type { JobEvent, ScanLogChunk } from "../types/schemas";

/** Live events of one scan over SSE (reconnect with Last-Event-ID). `active` false stops the stream. */
export function useScanEvents(scanId: string, active: boolean, onTerminal: () => void) {
  const { api } = useAuth();
  const [events, setEvents] = useState<JobEvent[]>([]);
  const [mode, setMode] = useState<LiveMode>("connecting");
  const [logTick, setLogTick] = useState(0);
  const terminal = useRef(onTerminal);
  terminal.current = onTerminal;

  useEffect(() => {
    setEvents([]);
    if (!active) return;
    const controller = new AbortController();
    void followEvents({
      signal: controller.signal,
      open: async (last, signal) => (await api.openStream(`/jobs/${encodeURIComponent(scanId)}/events`, { lastEventId: last, signal })).data,
      onMode: setMode,
      onEvent: (event) => {
        setEvents((known) => mergeEvents(known, [event]));
        if (event.event_type === "scan.log_appended") setLogTick((n) => n + 1);
        if (event.event_type === "scan.completed" || event.event_type === "scan.failed") terminal.current();
      },
    });
    return () => controller.abort();
  }, [api, scanId, active]);

  return { events, mode, logTick };
}

export interface LogState { text: string; trimmed: boolean; purged: boolean; problem: string | null; complete: boolean }
const EMPTY: LogState = { text: "", trimmed: false, purged: false, problem: null, complete: false };

/** Reads the scan log by byte offset; `wakeKey` changes when the server announced new output. */
export function useScanLog(scanId: string, settled: boolean, wakeKey: number) {
  const { api } = useAuth();
  const [state, setState] = useState<LogState>(EMPTY);
  const settledRef = useRef(settled);
  settledRef.current = settled;
  const wake = useRef<(() => void) | null>(null);
  const queryClient = useQueryClient();

  useEffect(() => { wake.current?.(); }, [wakeKey, settled]);

  useEffect(() => {
    setState(EMPTY);
    const controller = new AbortController();
    void followLog({
      signal: controller.signal,
      settled: () => settledRef.current,
      wake: (signal) => new Promise<void>((resolve) => {
        wake.current = resolve;
        signal.addEventListener("abort", () => resolve());
      }),
      fetchChunk: async (offset, signal) =>
        (await api.get<ScanLogChunk>(`/scans/${encodeURIComponent(scanId)}/logs`, { query: { offset }, signal })).data,
      onChunk: (chunk) => setState((s) => {
        const joined = appendLog(s.text, chunk.text);
        return { ...s, text: joined.text, trimmed: s.trimmed || joined.trimmed, problem: null, complete: chunk.complete };
      }),
      onProblem: (error) => setState((s) => {
        const reason = (error as { details?: { reason?: string }[] }).details?.[0]?.reason;
        if (reason === "log_purged") return { ...s, purged: true, problem: null };
        return { ...s, problem: (error as { code?: string }).code === "NOT_FOUND" ? "No log is available yet." : "The log could not be loaded. Retrying." };
      }),
    });
    return () => controller.abort();
  }, [api, scanId, queryClient]);

  return state;
}

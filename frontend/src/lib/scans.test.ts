// @vitest-environment node
import { describe, expect, it } from "vitest";
import errors from "../../../contracts/errors.json";
import { ApiError } from "../api/errors";
import { createSseParser, decodeJobEvent, type SseMessage } from "./sse";
import { followEvents, followLog, type LiveMode } from "./follow";
import { applyEvent, appendLog, describeLaunchError, foldEvents, LOG_LIMIT, mergeEvents, POLICY_TEXT, SCAN_ERROR_TEXT, stageText } from "./scans";
import { seedScans } from "../mocks/scanMock";
import type { JobEvent } from "../types/schemas";

const stream = (text: string) => new Response(text, { status: 200, headers: { "Content-Type": "text/event-stream" } });
const frame = (e: JobEvent) => `id: ${e.sequence}\ndata: ${JSON.stringify(e)}\n\n`;
const { scans, events } = seedScans();
const run1 = events["run-1"]!;
const noSleep = async () => undefined;

describe("event stream parser", () => {
  it("handles ids, comments, multi-line data and chunk boundaries", () => {
    const out: SseMessage[] = [];
    const p = createSseParser((m) => out.push(m));
    p.push(": keep-alive\n\nid: 4\nda");
    p.push("ta: {\"a\":1}\r");
    p.push("\n\r\ndata: x\ndata: y\n\n");
    expect(out).toEqual([{ id: "4", data: '{"a":1}' }, { id: null, data: "x\ny" }]);
  });
  it("accepts only well-formed known job events", () => {
    const good = frame(run1[0]!).split("data: ")[1]!.trim();
    expect(decodeJobEvent({ id: "1", data: good })?.sequence).toBe(1);
    expect(decodeJobEvent({ id: null, data: "not json" })).toBeNull();
    expect(decodeJobEvent({ id: null, data: JSON.stringify({ ...run1[0], event_type: "scan.mystery" }) })).toBeNull();
    expect(decodeJobEvent({ id: null, data: JSON.stringify({ ...run1[0], sequence: 0 }) })).toBeNull();
    expect(decodeJobEvent({ id: null, data: JSON.stringify({ ...run1[0], data: { stage: 5 } }) })).toBeNull();
  });
  it("keeps an unknown stage as a label", () => {
    const odd = { ...run1[0], data: { stage: "custom_phase", message: null } };
    expect((decodeJobEvent({ id: null, data: JSON.stringify(odd) })!.data as { stage: string }).stage).toBe("custom_phase");
    expect(stageText("custom_phase")).toBe("custom_phase");
    expect(stageText("importing")).toBe("Importing findings");
  });
});

describe("scan state", () => {
  it("folds events into a snapshot and never overwrites a finished one", () => {
    const base = { ...scans[2]! }; // req-3, queued
    const running = events["run-1"]!.slice(0, 2).reduce(applyEvent, base);
    expect(running.status).toBe("running");
    expect(running.stage).toBe("running");
    expect(running.queue_reason).toBeNull();
    expect(running.progress).toBeNull();
    expect(foldEvents(scans[0]!, [events["run-2"]![1]!]).status).toBe("completed");
    const failed = applyEvent(base, events["run-2"]![1]!);
    expect(failed.error).toEqual({ code: "IMPORT_FAILED", message: "Mock: import failed" });
    expect(applyEvent(base, run1[3]!).result).toEqual({ dojo_test_id: "31", findings_total: 3 });
  });
  it("merges events by sequence without duplicates", () => {
    const merged = mergeEvents([run1[1]!, run1[0]!], [run1[1]!, run1[2]!]);
    expect(merged.map((e) => e.sequence)).toEqual([1, 2, 3]);
  });
  it("trims very long logs to the newest output", () => {
    const r = appendLog("a".repeat(LOG_LIMIT), "bc");
    expect(r.trimmed).toBe(true);
    expect(r.text.length).toBe(LOG_LIMIT);
    expect(r.text.endsWith("bc")).toBe(true);
  });
  it("explains every code of the contract", () => {
    const policy = errors.api_errors.find((e) => e.code === "SCAN_POLICY_VIOLATION")!.details_codes!;
    expect(Object.keys(POLICY_TEXT).sort()).toEqual([...policy].sort());
    expect(Object.keys(SCAN_ERROR_TEXT).sort()).toEqual([...errors.scan_error_codes].sort());
  });
  it("describes launch failures", () => {
    const e = (code: any, details: object[] = []) => new ApiError({ code, message: "m", status: 422, details });
    expect(describeLaunchError(e("SCAN_POLICY_VIOLATION", [{ code: "ASSET_PAUSED" }]))).toBe(POLICY_TEXT.ASSET_PAUSED);
    expect(describeLaunchError(e("SCAN_POLICY_VIOLATION", [{ code: "NEW_RULE" }]))).toBe("The scan request breaks a safety rule.");
    expect(describeLaunchError(e("CONFLICT"))).toBe("An identical scan is already requested or running.");
  });
});

describe("following events", () => {
  const collect = () => {
    const seen: number[] = []; const modes: LiveMode[] = [];
    return { seen, modes, onEvent: (e: JobEvent) => seen.push(e.sequence), onMode: (m: LiveMode) => { if (modes[modes.length - 1] !== m) modes.push(m); } };
  };

  it("reconnects with Last-Event-ID, skips repeats and stops at the end of the scan", async () => {
    const c = collect(); const asked: (number | null)[] = [];
    const replies = [frame(run1[0]!) + frame(run1[1]!), frame(run1[1]!) + frame(run1[2]!) + frame(run1[3]!)];
    await followEvents({
      signal: new AbortController().signal, sleep: noSleep, ...c,
      open: async (last) => { asked.push(last); return stream(replies.shift()!); },
    });
    expect(asked).toEqual([null, 2]);
    expect(c.seen).toEqual([1, 2, 3, 4]);
    expect(c.modes[c.modes.length - 1]).toBe("ended");
  });

  it("falls back to polling after repeated failures and recovers", async () => {
    const c = collect(); let calls = 0;
    await followEvents({
      signal: new AbortController().signal, sleep: noSleep, ...c,
      open: async () => {
        calls += 1;
        if (calls <= 3) throw new ApiError({ code: "UPSTREAM_UNAVAILABLE", message: "x", status: 502 });
        return stream(run1.map(frame).join(""));
      },
    });
    expect(c.modes).toEqual(["connecting", "reconnecting", "polling", "live", "ended"]);
    expect(c.seen).toEqual([1, 2, 3, 4]);
  });

  it("stops at once and says so when the server allows no more streams", async () => {
    const c = collect(); let calls = 0;
    await followEvents({ signal: new AbortController().signal, sleep: noSleep, ...c, open: async () => { calls += 1; throw new ApiError({ code: "RATE_LIMITED", message: "x", status: 429 }); } });
    expect(calls).toBe(1);
    expect(c.modes).toEqual(["connecting", "limited"]);
  });

  it("gives up quietly when the scan is not visible and stops on abort", async () => {
    const c = collect(); let calls = 0;
    await followEvents({ signal: new AbortController().signal, sleep: noSleep, ...c, open: async () => { calls += 1; throw new ApiError({ code: "NOT_FOUND", message: "x", status: 404 }); } });
    expect(calls).toBe(1);
    expect(c.modes[c.modes.length - 1]).toBe("polling");
    const controller = new AbortController();
    let opened = 0;
    await followEvents({ signal: controller.signal, ...c, sleep: async () => controller.abort(), open: async () => { opened += 1; return stream(""); } });
    expect(opened).toBe(1);
  });
});

describe("following a log", () => {
  it("reads from offset zero using only returned offsets until complete", async () => {
    const asked: number[] = []; const text: string[] = [];
    const chunks = [{ text: "ab", next_offset: 2, complete: false }, { text: "cd", next_offset: 4, complete: false }, { text: "", next_offset: 4, complete: true }];
    await followLog({
      signal: new AbortController().signal, settled: () => false, sleep: noSleep, onProblem: () => undefined,
      fetchChunk: async (offset) => { asked.push(offset); return chunks.shift()!; }, onChunk: (c) => text.push(c.text),
    });
    expect(asked).toEqual([0, 2, 4]);
    expect(text.join("")).toBe("abcd");
  });
  it("stops once the scan is finished and nothing new arrives; stops at a purged log", async () => {
    let calls = 0;
    await followLog({ signal: new AbortController().signal, settled: () => true, sleep: noSleep, onProblem: () => undefined,
      fetchChunk: async () => { calls += 1; return { text: "", next_offset: 0, complete: false }; }, onChunk: () => undefined });
    expect(calls).toBe(1);
    const problems: unknown[] = [];
    await followLog({ signal: new AbortController().signal, settled: () => true, sleep: noSleep, onProblem: (e) => problems.push(e),
      fetchChunk: async () => { throw new ApiError({ code: "NOT_FOUND", message: "x", status: 404, details: [{ reason: "log_purged" }] }); }, onChunk: () => undefined });
    expect(problems.length).toBe(1);
  });
});

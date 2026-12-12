import { z } from "zod";
import { TransportError } from "../api/errors";
import type { JobEvent } from "../types/schemas";

export interface SseMessage { id: string | null; data: string }

/** Incremental Server-Sent Events parser (WHATWG rules for id, data and comment lines). */
export function createSseParser(onMessage: (message: SseMessage) => void) {
  let buffer = "";
  let heldReturn = false;
  return {
    push(text: string) {
      let chunk = (heldReturn ? "\r" : "") + text;
      heldReturn = chunk.endsWith("\r"); // a "\r\n" may be split across chunks
      if (heldReturn) chunk = chunk.slice(0, -1);
      buffer += chunk.replace(/\r\n?/g, "\n");
      let end: number;
      while ((end = buffer.indexOf("\n\n")) !== -1) {
        const block = buffer.slice(0, end);
        buffer = buffer.slice(end + 2);
        let id: string | null = null;
        const data: string[] = [];
        for (const line of block.split("\n")) {
          if (line === "" || line.startsWith(":")) continue;
          const colon = line.indexOf(":");
          const field = colon === -1 ? line : line.slice(0, colon);
          const value = colon === -1 ? "" : line.slice(colon + 1).replace(/^ /, "");
          if (field === "id" && !value.includes("\0")) id = value;
          else if (field === "data") data.push(value);
        }
        if (data.length > 0) onMessage({ id, data: data.join("\n") });
      }
    },
  };
}

const base = z.object({
  event_id: z.string(), occurred_at: z.string(), job_id: z.string(),
  sequence: z.number().int().min(1), data: z.record(z.unknown()),
});

// Stages are free labels: an unknown stage must still be shown, so it is not an enum here.
const payloads = {
  "scan.requested": z.object({ asset: z.string(), scanner: z.string(), profile: z.string(), environment: z.string(), target: z.string() }),
  "scan.queued": z.object({ reason: z.string() }),
  "scan.stage_changed": z.object({ stage: z.string(), message: z.string().nullable() }),
  "scan.log_appended": z.object({ offset: z.number(), length: z.number() }),
  "scan.completed": z.object({ status: z.literal("completed"), findings_total: z.number().nullable(), dojo_test_id: z.string().nullable() }),
  "scan.failed": z.object({ status: z.literal("failed"), stage: z.string().nullable(), error_code: z.string().nullable(), error: z.string(), reason: z.string().optional() }),
} as const;

/** Returns null for anything that is not a known, well-formed job event (unknown types are ignored). */
export function decodeJobEvent(message: SseMessage): JobEvent | null {
  let raw: unknown;
  try { raw = JSON.parse(message.data); } catch { return null; }
  const head = base.extend({ event_type: z.string() }).safeParse(raw);
  if (!head.success) return null;
  const schema = (payloads as Record<string, z.ZodTypeAny>)[head.data.event_type];
  if (!schema || !schema.safeParse(head.data.data).success) return null;
  return head.data as unknown as JobEvent;
}

/** Reads a whole response body as events until the server closes it. */
export async function readEvents(response: Response, onMessage: (message: SseMessage) => void): Promise<void> {
  const reader = response.body?.getReader();
  if (!reader) throw new TransportError("bad_response", response.status);
  const decoder = new TextDecoder();
  const parser = createSseParser(onMessage);
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      parser.push(decoder.decode(value, { stream: true }));
    }
  } finally {
    reader.releaseLock();
  }
}

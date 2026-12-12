import { useEffect } from "react";
import { useApiQuery, useTimeZone } from "../api/queries";
import { Badge, Details, QueryView } from "./data";
import { formatDateTime } from "../lib/format";
import type { CommandRun } from "../types/schemas";

export const RUN_TONE = { queued: "neutral", running: "neutral", succeeded: "good", failed: "bad", timed_out: "bad" } as const;
export const runIsOpen = (run: CommandRun | undefined) => run === undefined || run.status === "queued" || run.status === "running";

/** Status and redacted output of one command run; refreshes every 2 seconds until it ends. */
export function CommandRunView({ id, onEnd }: { id: string; onEnd?: (run: CommandRun) => void }) {
  const timeZone = useTimeZone();
  const query = useApiQuery<CommandRun>(`/commands/runs/${encodeURIComponent(id)}`, undefined, true, { ms: 2000, while: runIsOpen });
  const run = query.data?.data;
  const ended = run !== undefined && !runIsOpen(run);
  // Once, when the run ends; never while rendering.
  useEffect(() => { if (ended && run) onEnd?.(run); }, [ended]); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <QueryView query={query}>
      {(r) => (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-3">
            <Badge tone={RUN_TONE[r.status]}>{r.status.replace("_", " ")}</Badge>
            {runIsOpen(r) && <span className="text-sm text-muted-foreground">Refreshing every 2 seconds.</span>}
          </div>
          <Details items={[
            ["Command", r.command_id], ["Run", r.id], ["Requested by", r.requested_by],
            ["Started", formatDateTime(r.started_at, timeZone, "Not started")], ["Finished", formatDateTime(r.finished_at, timeZone, "Not finished")],
          ]} />
          {r.error && <p role="alert" className="rounded-md border border-danger p-3 text-sm text-danger">{r.error}</p>}
          <div className="space-y-1">
            <h2 className="text-lg font-semibold">Output</h2>
            <p className="text-sm text-muted-foreground">The server removes secrets from this output before it is sent.</p>
            {r.output === null || r.output === "" ? <p>No output yet.</p> : (
              <pre aria-label="Command output" className="max-h-96 overflow-auto whitespace-pre-wrap break-words rounded-md border border-border bg-muted p-3 text-sm">{r.output}</pre>
            )}
            {r.output_truncated && <p className="text-sm text-warning">The output was shortened by the server.</p>}
          </div>
        </div>
      )}
    </QueryView>
  );
}

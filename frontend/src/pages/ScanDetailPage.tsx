import { useRef } from "react";
import { Link, useParams } from "react-router";
import { useApiQuery, useTimeZone } from "../api/queries";
import { useAuth } from "../auth/AuthProvider";
import { Badge, Details, QueryView, Section } from "../components/data";
import { ScanStatus } from "../components/scans";
import { formatDateTime } from "../lib/format";
import { describeEvent, foldEvents, isTerminal, SCAN_ERROR_TEXT, stageText } from "../lib/scans";
import { useScanEvents, useScanLog } from "../scans/hooks";
import type { Scan } from "../types/schemas";
import type { LiveMode } from "../lib/follow";

const MODE_TEXT: Record<LiveMode, string> = {
  connecting: "Connecting to live updates…", live: "Live updates on.", reconnecting: "Connection lost. Reconnecting…",
  polling: "Live updates are unavailable. The page refreshes every 5 seconds.",
  limited: "Too many open scan views (5 per user). Close other scan pages for live updates. This page refreshes every 5 seconds.", ended: "The scan has finished.",
};

function LogViewer({ id, settled, wakeKey }: { id: string; settled: boolean; wakeKey: number }) {
  const log = useScanLog(id, settled, wakeKey);
  return (
    <Section title="Log">
      {log.purged ? <p>The log was removed after the retention period.</p> : (
        <>
          {log.problem && <p role="status" className="text-sm text-muted-foreground">{log.problem}</p>}
          {log.trimmed && <p className="text-sm text-muted-foreground">Earlier output is not shown.</p>}
          {/* Log text comes from scanners: always plain text. */}
          <pre tabIndex={0} aria-label="Scan log" className="max-h-96 overflow-auto whitespace-pre-wrap break-words rounded-md border border-border bg-card p-3 text-xs">
            {log.text || (log.complete ? "The log is empty." : "No output yet.")}
          </pre>
        </>
      )}
    </Section>
  );
}

export function ScanDetailPage() {
  const { id = "" } = useParams();
  const { can } = useAuth();
  const timeZone = useTimeZone();
  const modeRef = useRef<LiveMode>("connecting");
  // Polling fallback: while the event stream is not live, the snapshot is refreshed every 5 seconds.
  const query = useApiQuery<Scan>(`/scans/${encodeURIComponent(id)}`, undefined, true,
    { ms: 5000, while: (s) => !!s && !isTerminal(s.status) && modeRef.current !== "live" });
  const snapshot = query.data?.data;
  const finished = snapshot ? isTerminal(snapshot.status) : false;
  const { events, mode, logTick } = useScanEvents(id, !!snapshot && !finished, () => void query.refetch());
  modeRef.current = mode;

  return (
    <div className="space-y-4">
      <Link className="text-sm underline" to="/scans">Scan Center</Link>
      <h1 className="break-words text-2xl font-semibold">Scan {id}</h1>
      <QueryView query={query}>
        {(base) => {
          const scan = foldEvents(base, events);
          const done = isTerminal(scan.status);
          return (
            <div className="space-y-6">
              {!done && <p role="status" className="text-sm text-muted-foreground">{MODE_TEXT[mode]}</p>}
              <div className="flex flex-wrap items-center gap-3">
                <ScanStatus scan={{ status: scan.status, stage: null }} />
                {scan.stage && <Badge>{stageText(scan.stage)}</Badge>}
              </div>
              {scan.status === "queued" && scan.queue_reason && <p>Waiting: {scan.queue_reason}</p>}
              {scan.error && (
                <div role="alert" className="rounded-md border border-danger p-3 text-sm">
                  <p className="font-semibold text-danger">{SCAN_ERROR_TEXT[scan.error.code] ?? scan.error.code}</p>
                  <p className="break-words">{scan.error.message}</p>
                </div>
              )}
              <Details items={[
                ["Asset", can("assets.read") ? <Link className="underline" to={`/assets/${encodeURIComponent(scan.asset_id)}`}>{scan.asset_id}</Link> : scan.asset_id],
                ["Scanner and profile", `${scan.scanner} (${scan.profile})`],
                ["Environment", scan.environment],
                ["Target", scan.target || "—"],
                ["Started by", <span className="capitalize">{scan.trigger}</span>],
                ["Run", scan.run_id === null ? "Not started yet" : `run-${scan.run_id}`],
                ["Requested", formatDateTime(scan.requested_at, timeZone)],
                ["Started", formatDateTime(scan.started_at, timeZone, "Not started")],
                ["Finished", formatDateTime(scan.finished_at, timeZone, "—")],
                ["Attempt", String(scan.attempt)],
                ["Exit code", scan.exit_code === null ? "—" : String(scan.exit_code)],
                ["Findings imported", scan.result.findings_total === null ? "—" : String(scan.result.findings_total)],
                ["DefectDojo test", scan.result.dojo_test_id ?? "—"],
              ]} />
              {done && scan.status === "completed" && can("findings.read") && (
                <Link className="underline" to={`/findings?asset=${encodeURIComponent(scan.asset_id)}`}>Findings of {scan.asset_id}</Link>
              )}
              {events.some((e) => describeEvent(e)) && (
                <Section title="Progress">
                  <ol className="space-y-1 text-sm">
                    {events.filter((e) => describeEvent(e)).map((e) => (
                      <li key={e.sequence}><span className="text-muted-foreground">{formatDateTime(e.occurred_at, timeZone)}</span> {describeEvent(e)}</li>
                    ))}
                  </ol>
                </Section>
              )}
              <LogViewer id={id} settled={done} wakeKey={logTick} />
            </div>
          );
        }}
      </QueryView>
    </div>
  );
}

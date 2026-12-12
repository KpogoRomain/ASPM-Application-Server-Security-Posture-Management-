import { useSearchParams } from "react-router";
import { useApiQuery, useTimeZone } from "../api/queries";
import { Badge, QueryView, Table } from "../components/data";
import { Filters, Pagination, type FilterDef } from "../components/Filters";
import { formatDateTime } from "../lib/format";
import { AUDIT_FILTERS, listQuery } from "../lib/listQuery";
import type { AuditEvent } from "../types/schemas";

const filters: FilterDef[] = [
  { key: "actor_id", label: "Actor ID" }, { key: "action", label: "Action" }, { key: "resource_type", label: "Resource type" },
  { key: "outcome", label: "Outcome", options: [["success", "Success"], ["failure", "Failure"], ["denied", "Denied"]] },
  { key: "from", label: "From (UTC, like 2026-12-01T00:00:00Z)" }, { key: "to", label: "To (UTC, like 2026-12-07T00:00:00Z)" },
  { key: "sort", label: "Order", options: [["-occurred_at", "Newest first"], ["occurred_at", "Oldest first"]] },
];
const TONE = { success: "good", failure: "bad", denied: "warn" } as const;

export function AuditPanel() {
  const [params] = useSearchParams();
  const timeZone = useTimeZone();
  const query = useApiQuery<AuditEvent[]>("/audit", listQuery(params, AUDIT_FILTERS));
  return (
    <div className="space-y-4">
      <p className="text-sm text-muted-foreground">The audit log is append-only. Nothing here can be changed or deleted.</p>
      <Filters filters={filters} />
      <QueryView query={query}>
        {(events, meta) => (
          <>
            <p className="text-sm text-muted-foreground">{meta.total ?? events.length} events</p>
            {events.length === 0 ? <p>No events match.</p> : (
              <Table caption="Audit events" headers={["Time", "Actor", "Action", "Resource", "Outcome", "Request", "Address", "Details"]}>
                {events.map((e) => (
                  <tr key={e.id}>
                    <td>{formatDateTime(e.occurred_at, timeZone)}</td><td>{e.actor_username ?? "—"}</td><td>{e.action}</td>
                    <td>{e.resource_type}{e.resource_id ? ` ${e.resource_id}` : ""}</td>
                    <td><Badge tone={TONE[e.outcome]}>{e.outcome}</Badge></td><td className="break-all">{e.request_id}</td><td>{e.source_ip ?? "—"}</td>
                    <td>{Object.keys(e.metadata).length === 0 ? "—" : (
                      <details><summary>Show</summary><pre className="whitespace-pre-wrap break-words text-xs">{JSON.stringify(e.metadata, null, 2)}</pre></details>
                    )}</td>
                  </tr>
                ))}
              </Table>
            )}
            <Pagination meta={meta} />
          </>
        )}
      </QueryView>
    </div>
  );
}

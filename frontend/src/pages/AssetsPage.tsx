import { Link, useSearchParams } from "react-router";
import { useWrite } from "../api/mutations";
import { useApiQuery, useTimeZone } from "../api/queries";
import { useAuth } from "../auth/AuthProvider";
import { ErrorNote, SuccessNote } from "../components/forms";
import { Button } from "../components/ui/button";
import { Badge, QueryView, Table } from "../components/data";
import { Filters, Pagination, type FilterDef } from "../components/Filters";
import { formatDateTime } from "../lib/format";
import { ASSET_FILTERS, listQuery } from "../lib/listQuery";
import type { Asset, CommandRun } from "../types/schemas";

export const ASSET_TONE = { active: "good", paused: "warn", invalid: "bad" } as const;

const filters: FilterDef[] = [
  { key: "q", label: "Search" },
  { key: "status", label: "Status", options: [["active", "Active"], ["paused", "Paused"], ["invalid", "Invalid"]] },
  { key: "type", label: "Type", options: [["application", "Application"], ["server", "Server"]] },
  { key: "criticality", label: "Criticality" },
  { key: "sort", label: "Sort", options: [["name", "Name"], ["-criticality_weight", "Most critical"], ["-last_scan_at", "Last scanned"], ["next_scan_at", "Next scan"]] },
];

function ManageBar() {
  const sync = useWrite<void, CommandRun>((api) => api.post("/assets/sync"), ["/assets"]);
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap gap-3">
        <Link className="inline-flex min-h-10 items-center rounded-md bg-primary px-4 text-sm font-medium text-primary-foreground" to="/assets/new">Add asset</Link>
        <Button variant="ghost" disabled={sync.isPending} onClick={() => sync.mutate()}>Refresh from DefectDojo</Button>
      </div>
      <ErrorNote error={sync.error} />
      {sync.isSuccess && <SuccessNote>A refresh was requested. The list updates when it finishes.</SuccessNote>}
    </div>
  );
}

export function AssetsPage() {
  const [params] = useSearchParams();
  const { can } = useAuth();
  const query = useApiQuery<Asset[]>("/assets", listQuery(params, ASSET_FILTERS));
  const timeZone = useTimeZone();
  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-semibold">Assets</h1>
      {can("assets.manage") && <ManageBar />}
      <Filters filters={filters} />
      <QueryView query={query}>
        {(assets, meta) => (
          <>
            <p className="text-sm text-muted-foreground">{meta.total ?? assets.length} assets</p>
            {assets.length === 0 ? <p>No assets match.</p> : (
              <Table caption="Assets" headers={["Name", "Type", "Criticality", "Status", "Last scan", "Next scan"]}>
                {assets.map((a) => (
                  <tr key={a.id}>
                    <td><Link className="underline" to={`/assets/${encodeURIComponent(a.id)}`}>{a.name}</Link></td>
                    <td className="capitalize">{a.type}</td>
                    <td className="capitalize">{a.criticality}</td>
                    <td><Badge tone={ASSET_TONE[a.status]}>{a.status}</Badge></td>
                    <td>{formatDateTime(a.last_scan_at, timeZone, "Never")}</td>
                    <td>{formatDateTime(a.next_scan_at, timeZone, "Not scheduled")}</td>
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

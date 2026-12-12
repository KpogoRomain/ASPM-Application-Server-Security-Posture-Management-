import { useSearchParams } from "react-router";
import { useApiQuery, useTimeZone } from "../api/queries";
import { useAuth } from "../auth/AuthProvider";
import { QueryView, Section } from "../components/data";
import { Filters, Pagination, type FilterDef } from "../components/Filters";
import { ScanTable } from "../components/scans";
import { SCAN_FILTERS, listQuery } from "../lib/listQuery";
import { isTerminal } from "../lib/scans";
import type { Scan } from "../types/schemas";
import { LaunchForm } from "./LaunchForm";

const filters: FilterDef[] = [
  { key: "asset", label: "Asset" },
  { key: "scanner", label: "Scanner" },
  { key: "status", label: "Status", options: ["requested", "queued", "running", "completed", "failed"].map((s) => [s, s]) },
  { key: "trigger", label: "Started by", options: [["user", "A user"], ["scheduler", "The scheduler"], ["cli", "The command line"]] },
  { key: "sort", label: "Sort", options: [["-requested_at", "Newest request"], ["requested_at", "Oldest request"], ["-started_at", "Latest start"], ["-finished_at", "Latest finish"]] },
];

export function ScansPage() {
  const { can } = useAuth();
  const [params] = useSearchParams();
  const timeZone = useTimeZone();
  const query = useApiQuery<Scan[]>("/scans", listQuery(params, SCAN_FILTERS), true,
    { ms: 10000, while: (scans) => !!scans?.some((s) => !isTerminal(s.status)) });
  return (
    <div className="space-y-8">
      <h1 className="text-2xl font-semibold">Scan Center</h1>
      {can("scans.launch") && <LaunchForm />}
      <Section title="History">
        <Filters filters={filters} />
        <QueryView query={query}>
          {(scans, meta) => <><ScanTable scans={scans} timeZone={timeZone} /><Pagination meta={meta} /></>}
        </QueryView>
      </Section>
    </div>
  );
}

import { useSearchParams } from "react-router";
import { useApiQuery } from "../api/queries";
import { QueryView } from "../components/data";
import { Filters, Pagination, type FilterDef } from "../components/Filters";
import { FindingsTable } from "../components/findings";
import { label } from "../lib/format";
import { FINDING_FILTERS, listQuery } from "../lib/listQuery";
import { aggregationText } from "../lib/sources";
import type { Finding } from "../types/schemas";

const options = (values: string[], text = label): [string, string][] => values.map((v) => [v, text(v)]);
const severities = ["critical", "high", "medium", "low", "info"];

const filters: FilterDef[] = [
  { key: "q", label: "Search" },
  { key: "asset", label: "Asset" },
  { key: "priority", label: "Priority", options: options(["p1", "p2", "p3", "p4", "p5"], (v) => v.toUpperCase()) },
  { key: "severity", label: "Severity", options: options(severities) },
  { key: "status", label: "Status", options: options(["active", "mitigated", "false_positive", "risk_accepted", "out_of_scope", "duplicate"]) },
  { key: "origin", label: "Origin" },
  { key: "environment", label: "Environment", options: options(["production", "preproduction"]) },
  { key: "cve", label: "CVE" },
  { key: "kev", label: "Known exploited", options: [["true", "Yes"], ["false", "No"]] },
  { key: "sort", label: "Sort", options: [["priority", "Priority (P1 to P5)"], ["-priority", "Priority (P5 to P1)"], ["severity", "Severity, ascending"], ["-severity", "Severity, descending"], ["-epss_score", "Highest EPSS"], ["-first_seen", "Newest"]] },
];

export function FindingsPage() {
  const [params] = useSearchParams();
  const query = useApiQuery<Finding[]>("/findings", listQuery(params, FINDING_FILTERS));
  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-semibold">Findings</h1>
      <Filters filters={filters} />
      <QueryView query={query}>
        {(findings, meta) => (
          <>
            <p className="text-sm text-muted-foreground">
              {meta.total ?? findings.length} finding records. {aggregationText(meta) ?? "The same CVE can appear once for each origin."}
            </p>
            <FindingsTable findings={findings} />
            <Pagination meta={meta} />
          </>
        )}
      </QueryView>
    </div>
  );
}

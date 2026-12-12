import { Link, useSearchParams } from "react-router";
import { useApiQuery, useTimeZone } from "../api/queries";
import { Badge, QueryView, Table } from "../components/data";
import { Filters, Pagination, type FilterDef } from "../components/Filters";
import { formatDateTime } from "../lib/format";
import { DEPENDENCY_FILTERS, listQuery } from "../lib/listQuery";
import type { DependencyProject } from "../types/schemas";

const filters: FilterDef[] = [{ key: "q", label: "Search" }, { key: "asset", label: "Asset" }];

export function DependenciesPage() {
  const [params] = useSearchParams();
  const query = useApiQuery<DependencyProject[]>("/dependencies/projects", listQuery(params, DEPENDENCY_FILTERS));
  const timeZone = useTimeZone();
  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-semibold">Dependencies</h1>
      <p className="text-sm text-muted-foreground">Projects and vulnerable components tracked by Dependency-Track.</p>
      <Filters filters={filters} />
      <QueryView query={query}>
        {(projects, meta) => (
          <>
            <p className="text-sm text-muted-foreground">{meta.total ?? projects.length} projects</p>
            {projects.length === 0 ? <p>No projects match.</p> : (
              <Table caption="Dependency-Track projects"
                     headers={["Project", "Version", "Asset", "Critical", "High", "Medium", "Low", "Unassigned", "Components", "Last SBOM import"]}>
                {projects.map((p) => (
                  <tr key={p.uuid}>
                    <td><Link className="underline" to={`/dependencies/${encodeURIComponent(p.uuid)}`}>{p.name}</Link></td>
                    <td>{p.version ?? "—"}</td>
                    <td>{p.asset_id ? <Link className="underline" to={`/assets/${encodeURIComponent(p.asset_id)}`}>{p.asset_id}</Link> : <Badge>no asset</Badge>}</td>
                    <td>{p.metrics.critical}</td><td>{p.metrics.high}</td><td>{p.metrics.medium}</td>
                    <td>{p.metrics.low}</td><td>{p.metrics.unassigned}</td><td>{p.metrics.components}</td>
                    <td>{formatDateTime(p.last_bom_import, timeZone, "Never")}</td>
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

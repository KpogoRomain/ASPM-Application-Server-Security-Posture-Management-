import { Link, useParams, useSearchParams } from "react-router";
import { useApiQuery, useTimeZone } from "../api/queries";
import { Details, QueryView, Section, Table } from "../components/data";
import { Filters, Pagination, type FilterDef } from "../components/Filters";
import { SeverityBadge } from "../components/findings";
import { TabLinks } from "../components/forms";
import { formatDateTime, safeUrl } from "../lib/format";
import { DEPENDENCY_VULNERABILITY_FILTERS, listQuery } from "../lib/listQuery";
import type { DependencyComponent, DependencyProject, DependencyVulnerability } from "../types/schemas";

const severities: FilterDef = {
  key: "severity", label: "Severity",
  options: ["critical", "high", "medium", "low", "info", "unassigned"].map((s) => [s, s]),
};

function Components({ uuid }: { uuid: string }) {
  const [params] = useSearchParams();
  const query = useApiQuery<DependencyComponent[]>(`/dependencies/projects/${encodeURIComponent(uuid)}/components`, listQuery(params, []));
  return (
    <QueryView query={query}>
      {(components, meta) => (
        <>
          {components.length === 0 ? <p>No components.</p> : (
            <Table caption="Components" headers={["Name", "Version", "Package URL", "Vulnerabilities"]}>
              {components.map((c) => (
                <tr key={c.uuid}><td>{c.name}</td><td>{c.version ?? "—"}</td><td className="break-all">{c.purl ?? "—"}</td><td>{c.vulnerability_count}</td></tr>
              ))}
            </Table>
          )}
          <Pagination meta={meta} />
        </>
      )}
    </QueryView>
  );
}

function Vulnerabilities({ uuid }: { uuid: string }) {
  const [params] = useSearchParams();
  const query = useApiQuery<DependencyVulnerability[]>(`/dependencies/projects/${encodeURIComponent(uuid)}/vulnerabilities`, listQuery(params, DEPENDENCY_VULNERABILITY_FILTERS));
  return (
    <>
      <Filters filters={[severities]} />
      <QueryView query={query}>
        {(rows, meta) => (
          <>
            {rows.length === 0 ? <p>No vulnerabilities match.</p> : (
              <Table caption="Vulnerabilities" headers={["Vulnerability", "Severity", "CVSS", "Component", "Analysis state"]}>
                {rows.map((v) => (
                  <tr key={v.id}>
                    <td>{v.vulnerability.id} <span className="text-muted-foreground">({v.vulnerability.source})</span></td>
                    <td><SeverityBadge value={v.vulnerability.severity} /></td>
                    <td>{v.vulnerability.cvss ?? "—"}</td>
                    <td>{v.component.name} {v.component.version ?? ""}</td>
                    <td className="capitalize">{v.analysis_state.replace(/_/g, " ")}</td>
                  </tr>
                ))}
              </Table>
            )}
            <Pagination meta={meta} />
          </>
        )}
      </QueryView>
    </>
  );
}

export function DependencyDetailPage() {
  const { uuid = "" } = useParams();
  const [params] = useSearchParams();
  const timeZone = useTimeZone();
  const view = params.get("view") === "components" ? "components" : "vulnerabilities";
  const query = useApiQuery<DependencyProject>(`/dependencies/projects/${encodeURIComponent(uuid)}`);
  return (
    <div className="space-y-4">
      <Link className="text-sm underline" to="/dependencies">All projects</Link>
      <QueryView query={query}>
        {(p) => {
          const link = safeUrl(p.source_url);
          return (
            <div className="space-y-6">
              <h1 className="break-words text-2xl font-semibold">{p.name} {p.version ?? ""}</h1>
              <Details items={[
                ["Asset", p.asset_id ? <Link className="underline" to={`/assets/${encodeURIComponent(p.asset_id)}`}>{p.asset_id}</Link> : "Not linked to an asset"],
                ["Last SBOM import", formatDateTime(p.last_bom_import, timeZone, "Never")],
                ["Components", p.metrics.components],
                ["Critical / high / medium / low / unassigned", `${p.metrics.critical} / ${p.metrics.high} / ${p.metrics.medium} / ${p.metrics.low} / ${p.metrics.unassigned}`],
                ["Data retrieved", formatDateTime(p.retrieved_at, timeZone)],
                ["Dependency-Track", link ? <a className="underline" href={link} rel="noreferrer noopener" target="_blank">Open project</a> : "—"],
              ]} />
              <Section title={view === "components" ? "Components" : "Vulnerabilities"}>
                <TabLinks label="Project views" items={[
                  { to: "?view=vulnerabilities", text: "Vulnerabilities", current: view === "vulnerabilities" },
                  { to: "?view=components", text: "Components", current: view === "components" },
                ]} />
                {view === "components" ? <Components uuid={uuid} /> : <Vulnerabilities uuid={uuid} />}
              </Section>
            </div>
          );
        }}
      </QueryView>
    </div>
  );
}

import { Link, useParams, useSearchParams } from "react-router";
import { useApiQuery, useTimeZone } from "../api/queries";
import { useAuth } from "../auth/AuthProvider";
import { AuthorizationBadge } from "../components/AuthorizationBadge";
import { Badge, Details, QueryView, Section, Table } from "../components/data";
import { Pagination } from "../components/Filters";
import { FindingsTable } from "../components/findings";
import { ScanTable } from "../components/scans";
import { AssetManage } from "./AssetManage";
import { formatDateTime, label } from "../lib/format";
import { listQuery } from "../lib/listQuery";
import type { Asset, Finding, Scan } from "../types/schemas";
import { ASSET_TONE } from "./AssetsPage";

function AssetFindings({ id }: { id: string }) {
  const [params] = useSearchParams();
  const query = useApiQuery<Finding[]>(`/assets/${encodeURIComponent(id)}/findings`, listQuery(params, []));
  return (
    <Section title="Findings">
      <QueryView query={query}>{(findings, meta) => <><FindingsTable findings={findings} /><Pagination meta={meta} /></>}</QueryView>
    </Section>
  );
}

function AssetScans({ id, timeZone }: { id: string; timeZone: string }) {
  const query = useApiQuery<Scan[]>(`/assets/${encodeURIComponent(id)}/scans`, { page: 1, page_size: 10 });
  return (
    <Section title="Recent scans">
      <QueryView query={query}>
        {(scans) => <><ScanTable scans={scans} timeZone={timeZone} /><Link className="text-sm underline" to={`/scans?asset=${encodeURIComponent(id)}`}>All scans of this asset</Link></>}
      </QueryView>
    </Section>
  );
}

const list = (values: string[]) => (values.length ? values.join(", ") : "—");

export function AssetDetailPage() {
  const { id = "" } = useParams();
  const { can } = useAuth();
  const timeZone = useTimeZone();
  const query = useApiQuery<Asset>(`/assets/${encodeURIComponent(id)}`);
  return (
    <div className="space-y-4">
      <Link className="text-sm underline" to="/assets">All assets</Link>
      <h1 className="break-words text-2xl font-semibold">{id}</h1>
      <QueryView query={query}>
        {(a) => (
          <div className="space-y-6">
            <div className="flex flex-wrap items-start gap-4">
              <Badge tone={ASSET_TONE[a.status]}>{a.status}</Badge>
              <AuthorizationBadge authorization={a.authorization} />
            </div>
            {(a.errors.length > 0 || a.warnings.length > 0) && (
              <ul className="space-y-1 rounded-md border border-warning p-3 text-sm">
                {a.errors.map((e) => <li key={`e${e}`} className="text-danger">Error: {e}</li>)}
                {a.warnings.map((w) => <li key={`w${w}`} className="text-warning">Warning: {w}</li>)}
              </ul>
            )}
            <Details items={[
              ["Type", <span className="capitalize">{a.type}</span>],
              ["Product type", a.product_type],
              ["Criticality", `${a.criticality} (weight ${a.criticality_weight})`],
              ["Environments", list(a.environments)],
              ["Tags", list(a.tags)],
              ["Scan credential", a.has_credential ? "Configured" : "None"],
              ["Last scan", formatDateTime(a.last_scan_at, timeZone, "Never")],
              ["Next scan", formatDateTime(a.next_scan_at, timeZone, "Not scheduled")],
              ["Synced from DefectDojo", formatDateTime(a.synced_at, timeZone)],
              ["DefectDojo product ID", a.external_id],
            ]} />
            <Section title="Targets">
              <Details items={[
                ["Production URL", a.targets.prod_url ?? "—"],
                ["Pre-production URL", a.targets.preprod_url ?? "—"],
                ["Repository", a.targets.repo ? `${a.targets.repo} (${a.targets.repo_ref})` : "—"],
                ["Images", list(a.targets.images)],
                ["Hosts", list(a.targets.hosts)],
                ["Servers", list(a.targets.servers)],
                ["Wazuh agents", list(a.targets.wazuh_agents)],
              ]} />
            </Section>
            <Section title="Schedule">
              {a.schedule.length === 0 ? <p>No scheduled scans.</p> : (
                <Table caption="Schedule" headers={["Tool", "Profile", "Environment", "Target", "Every"]}>
                  {a.schedule.map((s) => (
                    <tr key={`${s.tool}-${s.profile}-${s.target_field}`}>
                      <td>{s.tool}</td><td>{s.profile}</td><td>{s.environment}</td><td>{label(s.target_field)}</td><td>{s.every}</td>
                    </tr>
                  ))}
                </Table>
              )}
            </Section>
          </div>
        )}
      </QueryView>
      {query.data && can("assets.manage") && <AssetManage asset={query.data.data} />}
      {query.data && can("scans.read") && <AssetScans id={id} timeZone={timeZone} />}
      {query.data && can("findings.read") && <AssetFindings id={id} />}
    </div>
  );
}

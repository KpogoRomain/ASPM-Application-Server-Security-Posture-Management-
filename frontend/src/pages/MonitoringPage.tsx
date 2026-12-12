import { useSearchParams } from "react-router";
import { useApiQuery, useTimeZone } from "../api/queries";
import { Badge, QueryView, Section, Table } from "../components/data";
import { Filters, Pagination, type FilterDef } from "../components/Filters";
import { SeverityBadge } from "../components/findings";
import { TabLinks } from "../components/forms";
import { formatDateTime } from "../lib/format";
import { listQuery, MONITORING_VULNERABILITY_FILTERS } from "../lib/listQuery";
import type { MonitoringAgent, MonitoringSummary, MonitoringVulnerability } from "../types/schemas";

const filters: FilterDef[] = [
  { key: "severity", label: "Severity", options: ["critical", "high", "medium", "low", "info"].map((s) => [s, s]) },
  { key: "agent", label: "Agent" },
];

const Stat = ({ name, value }: { name: string; value: number }) => (
  <div className="rounded-md border border-border p-3"><p className="text-sm text-muted-foreground">{name}</p><p className="text-2xl font-semibold">{value}</p></div>
);

function Summary() {
  const query = useApiQuery<MonitoringSummary>("/monitoring/summary");
  return (
    <QueryView query={query}>
      {(s) => (
        <div className="grid gap-4 md:grid-cols-2">
          <Section title="Agents">
            {s.agents === null ? <p>Agent figures are unavailable.</p> : (
              <div className="grid grid-cols-3 gap-3"><Stat name="Total" value={s.agents.total} /><Stat name="Active" value={s.agents.active} /><Stat name="Disconnected" value={s.agents.disconnected} /></div>
            )}
          </Section>
          <Section title="Wazuh vulnerabilities">
            {s.vulnerabilities === null ? <p>Vulnerability figures are unavailable.</p> : (
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <Stat name="Critical" value={s.vulnerabilities.critical} /><Stat name="High" value={s.vulnerabilities.high} />
                <Stat name="Medium" value={s.vulnerabilities.medium} /><Stat name="Low" value={s.vulnerabilities.low} />
              </div>
            )}
          </Section>
        </div>
      )}
    </QueryView>
  );
}

const AGENT_TONE = (status: string) => (status === "active" ? "good" : status === "disconnected" ? "bad" : "neutral") as "good" | "bad" | "neutral";

function Agents({ timeZone }: { timeZone: string }) {
  const [params] = useSearchParams();
  const query = useApiQuery<MonitoringAgent[]>("/monitoring/agents", listQuery(params, []));
  return (
    <QueryView query={query}>
      {(agents, meta) => (
        <>
          {agents.length === 0 ? <p>No agents.</p> : (
            <Table caption="Wazuh agents" headers={["Name", "Agent ID", "Status", "IP address", "Operating system", "Last keep-alive"]}>
              {agents.map((a) => (
                <tr key={a.id}><td>{a.name}</td><td>{a.id}</td><td><Badge tone={AGENT_TONE(a.status)}>{a.status}</Badge></td>
                  <td>{a.ip ?? "—"}</td><td>{a.os ?? "—"}</td><td>{formatDateTime(a.last_keepalive, timeZone, "Never")}</td></tr>
              ))}
            </Table>
          )}
          <Pagination meta={meta} />
        </>
      )}
    </QueryView>
  );
}

function Vulnerabilities({ timeZone }: { timeZone: string }) {
  const [params] = useSearchParams();
  const query = useApiQuery<MonitoringVulnerability[]>("/monitoring/vulnerabilities", listQuery(params, MONITORING_VULNERABILITY_FILTERS));
  return (
    <>
      <Filters filters={filters} />
      <QueryView query={query}>
        {(rows, meta) => (
          <>
            {rows.length === 0 ? <p>No vulnerabilities match.</p> : (
              <Table caption="Wazuh vulnerabilities" headers={["Agent", "CVE", "Severity", "Package", "Detected"]}>
                {rows.map((v) => (
                  <tr key={`${v.agent_id}/${v.cve}/${v.package ?? ""}`}><td>{v.agent_name}</td><td>{v.cve}</td>
                    <td><SeverityBadge value={v.severity} /></td><td>{v.package ?? "—"}</td><td>{formatDateTime(v.detected_at, timeZone, "—")}</td></tr>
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

export function MonitoringPage() {
  const [params] = useSearchParams();
  const timeZone = useTimeZone();
  const view = params.get("view") === "vulnerabilities" ? "vulnerabilities" : "agents";
  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-semibold">Monitoring</h1>
      <p className="text-sm text-muted-foreground">Host data from Wazuh. These vulnerabilities are not DefectDojo findings and are never added to finding counts.</p>
      <Summary />
      <TabLinks label="Monitoring views" items={[
        { to: "/monitoring", text: "Agents", current: view === "agents" },
        { to: "/monitoring?view=vulnerabilities", text: "Vulnerabilities", current: view === "vulnerabilities" },
      ]} />
      {view === "agents" ? <Agents timeZone={timeZone} /> : <Vulnerabilities timeZone={timeZone} />}
    </div>
  );
}

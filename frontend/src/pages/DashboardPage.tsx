import { useApiQuery, useTimeZone } from "../api/queries";
import { CountChart } from "../components/CountChart";
import { QueryView, Section } from "../components/data";
import { IntegrationStrip } from "../components/IntegrationStrip";
import { formatDateTime } from "../lib/format";
import { aggregationText, unavailableSources } from "../lib/sources";
import type { DashboardSummary } from "../types/schemas";

function Stat({ title, value }: { title: string; value: number }) {
  return (
    <div className="rounded-lg border border-border bg-card p-4">
      <p className="text-sm text-muted-foreground">{title}</p>
      <p className="text-3xl font-semibold">{value}</p>
    </div>
  );
}

export function DashboardPage() {
  const query = useApiQuery<DashboardSummary>("/dashboard/summary");
  const timeZone = useTimeZone();
  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-semibold">Dashboard</h1>
      <QueryView query={query}>
        {(data, meta) => {
          const findings = data.findings; // null while its source is unavailable (contract 1.2.1), never zeros
          const down = unavailableSources(meta);
          const checked = data.integrations.map((i) => i.checked_at).sort()[0];
          return (
            <div className="space-y-6">
              <Section title="Integrations">
                <IntegrationStrip items={data.integrations} />
                {checked && <p className="text-sm text-muted-foreground">Oldest check: {formatDateTime(checked, timeZone)}</p>}
              </Section>
              <Section title="Open findings">
                {findings === null ? (
                  <p>Finding figures are unavailable{down.length ? ` while ${down.map((d) => d.name).join(" and ")} cannot be reached` : ""}.</p>
                ) : (
                  <>
                    {aggregationText(meta) && <p className="text-sm text-muted-foreground">{aggregationText(meta)}</p>}
                    <div className="grid gap-3 sm:grid-cols-2">
                      <Stat title="Open findings" value={findings.open_total} />
                      <Stat title="Known exploited (KEV)" value={findings.known_exploited} />
                    </div>
                    <div className="grid gap-3 lg:grid-cols-2">
                      <CountChart title="By priority" data={(["p1", "p2", "p3", "p4", "p5", "unprioritized"] as const)
                        .map((k) => ({ name: k === "unprioritized" ? "None" : k.toUpperCase(), count: findings.by_priority[k] }))} />
                      <CountChart title="By severity" data={(["critical", "high", "medium", "low", "info"] as const)
                        .map((k) => ({ name: k, count: findings.by_severity[k] }))} />
                    </div>
                  </>
                )}
              </Section>
              <Section title="Assets">
                <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
                  <Stat title="Total assets" value={data.assets.total} />
                  <Stat title="Active" value={data.assets.active} />
                  <Stat title="Paused" value={data.assets.paused} />
                  <Stat title="Invalid" value={data.assets.invalid} />
                  <Stat title="Stale coverage" value={data.stale_coverage} />
                </div>
              </Section>
              <Section title="Scans, last 7 days">
                <div className="grid gap-3 sm:grid-cols-3">
                  <Stat title="Completed" value={data.scans_7d.completed} />
                  <Stat title="Failed" value={data.scans_7d.failed} />
                  <Stat title="Running" value={data.scans_7d.running} />
                </div>
              </Section>
            </div>
          );
        }}
      </QueryView>
    </div>
  );
}

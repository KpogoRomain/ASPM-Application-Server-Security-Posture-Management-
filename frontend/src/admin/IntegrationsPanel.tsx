import { useApiQuery, useTimeZone } from "../api/queries";
import { useWrite } from "../api/mutations";
import { Badge, QueryView, Table } from "../components/data";
import { ErrorNote } from "../components/forms";
import { Button } from "../components/ui/button";
import { formatDateTime } from "../lib/format";
import { sourceName } from "../lib/sources";
import type { IntegrationHealth } from "../types/schemas";

const TONE = { ok: "good", warn: "warn", fail: "bad", disabled: "neutral", unknown: "neutral" } as const;

export function IntegrationsPanel() {
  const timeZone = useTimeZone();
  const query = useApiQuery<IntegrationHealth[]>("/integrations");
  const check = useWrite<string, IntegrationHealth>((api, id) => api.post(`/integrations/${encodeURIComponent(id)}/check`), ["/integrations", "/dashboard"]);
  return (
    <div className="space-y-4">
      <ErrorNote error={check.error} />
      <QueryView query={query}>
        {(items) => (
          <Table caption="Integrations" headers={["Integration", "Status", "Detail", "Checked", "Latency", "Actions"]}>
            {items.map((i) => (
              <tr key={i.id}>
                <td>{sourceName(i.id)}</td><td><Badge tone={TONE[i.status]}>{i.status}</Badge></td><td>{i.detail}</td>
                <td>{formatDateTime(i.checked_at, timeZone)}</td><td>{i.latency_ms === null ? "—" : `${i.latency_ms} ms`}</td>
                <td><Button variant="ghost" aria-label={`Check ${sourceName(i.id)} now`} disabled={check.isPending} onClick={() => check.mutate(i.id)}>Check now</Button></td>
              </tr>
            ))}
          </Table>
        )}
      </QueryView>
    </div>
  );
}

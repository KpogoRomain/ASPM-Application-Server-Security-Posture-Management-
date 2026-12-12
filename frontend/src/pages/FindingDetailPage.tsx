import { Link, useParams } from "react-router";
import { useApiQuery, useTimeZone } from "../api/queries";
import { useAuth } from "../auth/AuthProvider";
import { Badge, Details, QueryView, Section } from "../components/data";
import { SeverityBadge } from "../components/findings";
import { formatDateTime, label, percent, safeUrl } from "../lib/format";
import type { Finding } from "../types/schemas";

export function FindingDetailPage() {
  const { id = "" } = useParams();
  const { can } = useAuth();
  const timeZone = useTimeZone();
  const query = useApiQuery<Finding>(`/findings/${encodeURIComponent(id)}`);
  return (
    <div className="space-y-4">
      <Link className="text-sm underline" to="/findings">All findings</Link>
      <QueryView query={query}>
        {(f) => {
          const url = safeUrl(f.source_url);
          return (
            <div className="space-y-6">
              <h1 className="break-words text-2xl font-semibold">{f.title}</h1>
              {f.known_exploited && <Badge tone="bad">Known exploited{f.kev_date ? ` since ${f.kev_date}` : ""}</Badge>}
              <Details items={[
                ["Priority", <span className="uppercase">{f.priority ?? "—"}</span>],
                ["Severity (current in DefectDojo)", <SeverityBadge value={f.severity} />],
                ["Original severity", <SeverityBadge value={f.original_severity} />],
                ["Origin", label(f.origin)],
                ["Status", <span className="capitalize">{label(f.status)}</span>],
                ["Asset", can("assets.read") ? <Link className="underline" to={`/assets/${encodeURIComponent(f.asset.id)}`}>{f.asset.name}</Link> : f.asset.name],
                ["Environment", f.environment ?? "—"],
                ["Engagement", `${f.engagement.name} (${f.engagement.id})`],
                ["Test ID", f.test_id ?? "—"],
                ["Component", f.component ?? "—"],
                ["CVE", f.cve.length ? f.cve.join(", ") : "—"],
                ["EPSS score", percent(f.epss_score)],
                ["EPSS percentile", percent(f.epss_percentile)],
                ["First seen", formatDateTime(f.first_seen, timeZone)],
                ["Last seen", formatDateTime(f.last_seen, timeZone)],
                ["Retrieved", formatDateTime(f.retrieved_at, timeZone)],
              ]} />
              {/* Upstream text is shown as text, never as markup. */}
              <Section title="Description"><p className="whitespace-pre-wrap break-words">{f.description ?? "No description."}</p></Section>
              <Section title="Remediation"><p className="whitespace-pre-wrap break-words">{f.remediation ?? "No remediation given."}</p></Section>
              {url && <a className="underline" href={url} target="_blank" rel="noopener noreferrer">Open in DefectDojo ({f.external_id})</a>}
            </div>
          );
        }}
      </QueryView>
    </div>
  );
}

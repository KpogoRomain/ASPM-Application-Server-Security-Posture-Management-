import { Link } from "react-router";
import { label, percent } from "../lib/format";
import type { Finding } from "../types/schemas";
import { Badge, Table } from "./data";

const TONE = { critical: "bad", high: "bad", medium: "warn", low: "neutral", info: "neutral", unassigned: "neutral" } as const;

export const SeverityBadge = ({ value }: { value: Finding["severity"] | "unassigned" | null }) =>
  value ? <Badge tone={TONE[value]}>{value}</Badge> : <span>—</span>;

export function FindingsTable({ findings }: { findings: Finding[] }) {
  if (findings.length === 0) return <p>No findings match.</p>;
  return (
    <Table caption="Findings" headers={["Title", "Priority", "Severity", "Original severity", "Origin", "Asset", "Environment", "Status", "EPSS"]}>
      {findings.map((f) => (
        <tr key={f.id}>
          <td className="min-w-64">
            <Link className="underline" to={`/findings/${encodeURIComponent(f.id)}`}>{f.title}</Link>
            {f.known_exploited && <> <Badge tone="bad">Known exploited</Badge></>}
          </td>
          <td className="uppercase">{f.priority ?? "—"}</td>
          <td><SeverityBadge value={f.severity} /></td>
          <td><SeverityBadge value={f.original_severity} /></td>
          <td>{label(f.origin)}</td>
          <td>{f.asset.name}</td>
          <td>{f.environment ?? "—"}</td>
          <td className="capitalize">{label(f.status)}</td>
          <td>{percent(f.epss_score)}</td>
        </tr>
      ))}
    </Table>
  );
}

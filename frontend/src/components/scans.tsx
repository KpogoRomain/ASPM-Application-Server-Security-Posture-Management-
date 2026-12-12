import { Link } from "react-router";
import { formatDateTime } from "../lib/format";
import { STATUS_TONE, stageText } from "../lib/scans";
import type { Scan } from "../types/schemas";
import { Badge, Table } from "./data";

export const ScanStatus = ({ scan }: { scan: Pick<Scan, "status" | "stage"> }) => (
  <span className="inline-flex flex-wrap items-center gap-2">
    <Badge tone={STATUS_TONE[scan.status]}>{scan.status}</Badge>
    {(scan.status === "running" || scan.status === "queued") && scan.stage && <span className="text-sm text-muted-foreground">{stageText(scan.stage)}</span>}
  </span>
);

export function ScanTable({ scans, timeZone }: { scans: Scan[]; timeZone: string }) {
  if (scans.length === 0) return <p>No scans match.</p>;
  return (
    <Table caption="Scans" headers={["Scan", "Asset", "Scanner", "Profile", "Environment", "Started by", "Status", "Requested", "Finished"]}>
      {scans.map((s) => (
        <tr key={s.id}>
          <td><Link className="underline" to={`/scans/${encodeURIComponent(s.id)}`}>{s.id}</Link></td>
          <td>{s.asset_id}</td><td>{s.scanner}</td><td>{s.profile}</td><td>{s.environment}</td>
          <td className="capitalize">{s.trigger}</td>
          <td><ScanStatus scan={s} /></td>
          <td>{formatDateTime(s.requested_at, timeZone)}</td>
          <td>{formatDateTime(s.finished_at, timeZone, "—")}</td>
        </tr>
      ))}
    </Table>
  );
}

import { sourceName } from "../lib/sources";
import type { IntegrationHealth } from "../types/schemas";
import { Badge } from "./data";

const TONE = { ok: "good", warn: "warn", fail: "bad", disabled: "neutral", unknown: "neutral" } as const;

export function IntegrationStrip({ items }: { items: IntegrationHealth[] }) {
  if (items.length === 0) return <p className="text-sm text-muted-foreground">No integration status reported.</p>;
  return (
    <ul className="flex flex-wrap gap-2" aria-label="Integration status">
      {items.map((item) => (
        <li key={item.id} title={item.detail} className="flex items-center gap-2 rounded-md border border-border bg-card px-3 py-2 text-sm">
          <span>{sourceName(item.id)}</span>
          <Badge tone={TONE[item.status]}>{item.status}</Badge>
          <span className="sr-only">{item.detail}</span>
        </li>
      ))}
    </ul>
  );
}

import type { UseQueryResult } from "@tanstack/react-query";
import type { ReactNode } from "react";
import type { ApiResult, Meta } from "../api/client";
import { describeError, isApiError } from "../api/errors";
import { sourceName, unavailableSources } from "../lib/sources";
import { Button } from "./ui/button";

export function PartialBanner({ meta }: { meta: Meta | undefined }) {
  const down = unavailableSources(meta);
  if (!meta?.partial && down.length === 0) return null;
  return (
    <div role="alert" className="rounded-md border border-warning p-3 text-sm">
      <p className="font-semibold text-warning">Partial data: what you see may be incomplete.</p>
      <ul>{down.map((s) => <li key={s.id}>{s.name} is unavailable{s.error ? `: ${s.error}` : "."}</li>)}</ul>
    </div>
  );
}

const hasGap = (meta: Meta | undefined) => meta?.partial === true || unavailableSources(meta).length > 0;

function errorText(error: unknown) {
  if (isApiError(error, "NOT_FOUND")) return "Not found.";
  if (isApiError(error, "UPSTREAM_UNAVAILABLE")) {
    const source = (error.details[0] as { source?: string } | undefined)?.source;
    return `${source ? sourceName(source) : "An integration"} is unavailable. ${describeError(error)}`;
  }
  return describeError(error);
}

/** Loading, error and partial-data handling shared by every data page. */
export function QueryView<T>({ query, children }: {
  query: UseQueryResult<ApiResult<T>>;
  children: (data: T, meta: Meta) => ReactNode;
}) {
  if (query.data === undefined) {
    if (query.isError) {
      return (
        <div role="alert" className="space-y-3 rounded-md border border-danger p-3 text-sm">
          <p>{errorText(query.error)}</p>
          <Button variant="ghost" onClick={() => void query.refetch()}>Try again</Button>
        </div>
      );
    }
    return <p role="status">Loading…</p>;
  }
  return (
    <div className="space-y-4" aria-busy={query.isFetching}>
      {query.isError && <p role="alert" className="text-sm text-danger">Refresh failed. {errorText(query.error)}</p>}
      <PartialBanner meta={query.data.meta} />
      {/* An empty answer while a source is down is missing data, not "no results". */}
      {Array.isArray(query.data.data) && query.data.data.length === 0 && hasGap(query.data.meta)
        ? <p role="status" className="text-sm text-muted-foreground">No rows could be loaded because a data source is unavailable. This is not an empty result.</p>
        : children(query.data.data, query.data.meta)}
    </div>
  );
}

export function Badge({ children, tone = "neutral" }: { children: ReactNode; tone?: "neutral" | "good" | "warn" | "bad" }) {
  const tones = { neutral: "border-border", good: "border-success text-success", warn: "border-warning text-warning", bad: "border-danger text-danger" };
  return <span className={`inline-block rounded-full border px-2 py-0.5 text-xs capitalize ${tones[tone]}`}>{children}</span>;
}

export function Table({ caption, headers, children }: { caption: string; headers: string[]; children: ReactNode }) {
  return (
    <div className="overflow-x-auto rounded-md border border-border" tabIndex={0} role="region" aria-label={caption}>
      <table className="w-full text-left text-sm">
        <caption className="sr-only">{caption}</caption>
        <thead className="bg-muted"><tr>{headers.map((h) => <th key={h} scope="col" className="p-2 font-medium">{h}</th>)}</tr></thead>
        <tbody className="divide-y divide-border [&_td]:p-2 [&_td]:align-top">{children}</tbody>
      </table>
    </div>
  );
}

export function Details({ items }: { items: [string, ReactNode][] }) {
  return (
    <dl className="grid gap-x-6 gap-y-3 sm:grid-cols-2">
      {items.map(([term, value]) => (
        <div key={term}>
          <dt className="text-sm text-muted-foreground">{term}</dt>
          <dd className="break-words">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Section({ title, children }: { title: string; children: ReactNode }) {
  return <section className="space-y-3"><h2 className="text-lg font-semibold">{title}</h2>{children}</section>;
}

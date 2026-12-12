export const PAGE_SIZE = 25;

export const ASSET_FILTERS = ["q", "status", "type", "criticality", "sort"] as const;
export const SCAN_FILTERS = ["asset", "scanner", "status", "trigger", "sort"] as const;
export const DEPENDENCY_FILTERS = ["q", "asset"] as const;
export const DEPENDENCY_VULNERABILITY_FILTERS = ["severity"] as const;
export const SCHEDULE_FILTERS = ["asset", "tool", "decision"] as const;
export const MONITORING_VULNERABILITY_FILTERS = ["severity", "agent"] as const;
export const USER_FILTERS = ["q", "active", "role", "sort"] as const;
export const AUDIT_FILTERS = ["actor_id", "action", "resource_type", "outcome", "from", "to", "sort"] as const;
export const FINDING_FILTERS = ["q", "asset", "priority", "severity", "status", "origin", "environment", "cve", "kev", "sort"] as const;

/** Only parameters of the contract are sent: the server rejects unknown ones. */
export function listQuery(params: URLSearchParams, allowed: readonly string[]): Record<string, string | number> {
  const page = Number(params.get("page"));
  const query: Record<string, string | number> = {
    page: Number.isInteger(page) && page > 0 ? page : 1,
    page_size: PAGE_SIZE,
  };
  for (const key of allowed) {
    const value = params.get(key)?.trim();
    if (value) query[key] = value;
  }
  return query;
}

/** Changing a filter returns to the first page. */
export function withParam(params: URLSearchParams, key: string, value: string): URLSearchParams {
  const next = new URLSearchParams(params);
  if (value) next.set(key, value); else next.delete(key);
  if (key !== "page") next.delete("page");
  return next;
}

export const DEFAULT_TIME_ZONE = "Africa/Lome";

/** Wire times are UTC; they are shown in the scheduler time zone. */
export function formatDateTime(iso: string | null | undefined, timeZone = DEFAULT_TIME_ZONE, empty = "—"): string {
  if (!iso) return empty;
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  const options: Intl.DateTimeFormatOptions = { dateStyle: "medium", timeStyle: "short", hourCycle: "h23" };
  try {
    return new Intl.DateTimeFormat("en-GB", { ...options, timeZone }).format(date);
  } catch {
    return new Intl.DateTimeFormat("en-GB", { ...options, timeZone: DEFAULT_TIME_ZONE }).format(date);
  }
}

export const label = (value: string) => value.replace(/_/g, " ");

export const percent = (value: number | null) => (value === null ? "—" : `${(value * 100).toFixed(1)}%`);

/** Links from upstream data are followed only when they are plain web addresses. */
export function safeUrl(value: string | null): string | null {
  return value && /^https?:\/\//i.test(value) ? value : null;
}

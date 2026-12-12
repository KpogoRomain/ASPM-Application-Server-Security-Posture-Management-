import { useQuery } from "@tanstack/react-query";
import { useAuth } from "../auth/AuthProvider";
import { DEFAULT_TIME_ZONE } from "../lib/format";
import type { SystemInfo } from "../types/schemas";

export interface PollOptions<T> { ms: number; while: (data: T | undefined) => boolean }

export function useApiQuery<T>(path: string, query?: Record<string, string | number>, enabled = true, poll?: PollOptions<T>) {
  const { api } = useAuth();
  return useQuery({
    queryKey: ["api", path, query ?? {}],
    queryFn: ({ signal }) => api.get<T>(path, { query, signal }),
    // Keep the old page visible while the next one loads, but never data of another path.
    placeholderData: (previous, previousQuery) =>
      previousQuery?.queryKey[1] === path ? previous : undefined,
    enabled,
    refetchInterval: poll ? (q) => (poll.while(q.state.data?.data) ? poll.ms : false) : false,
  });
}

export function useTimeZone(): string {
  const { can } = useAuth();
  const info = useApiQuery<SystemInfo>("/system/info", undefined, can("dashboard.read"));
  return info.data?.data.timezone || DEFAULT_TIME_ZONE;
}

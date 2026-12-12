import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useAuth } from "../auth/AuthProvider";
import type { ApiClient, ApiResult } from "./client";

/**
 * Run one write request. When it succeeds, every cached read whose path starts with one of `refresh`
 * is fetched again, so lists and detail pages never show the state from before the change.
 */
export function useWrite<V, R = unknown>(
  run: (api: ApiClient, variables: V) => Promise<ApiResult<R>>,
  refresh: readonly string[] = [],
  onDone?: (result: R, variables: V) => void,
) {
  const { api } = useAuth();
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (variables: V) => run(api, variables),
    onSuccess: async (result, variables) => {
      await queryClient.invalidateQueries({
        predicate: (q) => q.queryKey[0] === "api" && refresh.some((p) => String(q.queryKey[1]).startsWith(p)),
      });
      onDone?.(result.data, variables);
    },
  });
}

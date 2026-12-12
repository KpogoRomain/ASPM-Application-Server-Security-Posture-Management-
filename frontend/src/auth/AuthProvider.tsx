import { useQuery, useQueryClient } from "@tanstack/react-query";
import { createContext, useCallback, useContext, useEffect, useMemo, type ReactNode } from "react";
import type { ApiClient } from "../api/client";
import { describeError } from "../api/errors";
import { Button } from "../components/ui/button";
import { can, type PermissionId } from "./permissions";
import { ANONYMOUS, fetchSession, logout, type Session } from "./session";

const AUTH_KEY = ["auth", "me"] as const;

interface AuthValue {
  api: ApiClient;
  session: Session;
  can: (id: PermissionId) => boolean;
  refresh: () => Promise<void>;
  signOut: () => Promise<void>;
}

const AuthContext = createContext<AuthValue | null>(null);

export function AuthProvider({ api, children }: { api: ApiClient; children: ReactNode }) {
  const queryClient = useQueryClient();
  // No interval or focus refetch: polling /auth/me could keep an idle session alive.
  const query = useQuery({
    queryKey: AUTH_KEY, queryFn: () => fetchSession(api),
    staleTime: Infinity, retry: false, refetchOnWindowFocus: false, refetchOnReconnect: false,
  });

  const dropData = useCallback(() => {
    queryClient.removeQueries({ predicate: (q) => q.queryKey[0] !== "auth" });
  }, [queryClient]);

  const refresh = useCallback(async () => {
    dropData();
    await queryClient.refetchQueries({ queryKey: AUTH_KEY }, { throwOnError: true });
  }, [dropData, queryClient]);

  const signOut = useCallback(async () => {
    await logout(api);
    queryClient.setQueryData(AUTH_KEY, ANONYMOUS);
    dropData();
  }, [api, dropData, queryClient]);

  useEffect(() => api.onSessionLost((error) => {
    dropData();
    if (error.code === "UNAUTHENTICATED") queryClient.setQueryData(AUTH_KEY, ANONYMOUS);
    else void queryClient.refetchQueries({ queryKey: AUTH_KEY });
  }), [api, dropData, queryClient]);

  const session = query.data;
  const value = useMemo<AuthValue | null>(() => session ? {
    api, session, refresh, signOut,
    can: (id) => session.kind === "session" && session.me.state === "authenticated" && can(session.me.permissions, id),
  } : null, [api, session, refresh, signOut]);

  if (value) return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
  return (
    <main className="grid min-h-screen place-items-center p-4">
      {query.isError ? (
        <div role="alert" className="max-w-sm space-y-3 text-center">
          <p>{describeError(query.error)}</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </div>
      ) : <p role="status">Loading…</p>}
    </main>
  );
}

export function useAuth(): AuthValue {
  const value = useContext(AuthContext);
  if (!value) throw new Error("useAuth must be used inside AuthProvider");
  return value;
}

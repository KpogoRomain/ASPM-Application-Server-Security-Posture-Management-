import { Navigate, Outlet, useLocation } from "react-router";
import { useAuth } from "./AuthProvider";
import type { PermissionId } from "./permissions";
import { redirectFor } from "./routing";
import { Forbidden } from "../pages/Placeholder";

/** Keeps the browser on the page that matches the login state machine. */
export function SessionGate() {
  const { session } = useAuth();
  const location = useLocation();
  const returnTo = (location.state as { returnTo?: unknown } | null)?.returnTo;
  const target = redirectFor(session, location.pathname, returnTo);
  if (target === null) return <Outlet />;
  const current = `${location.pathname}${location.search}`;
  return <Navigate to={target} replace state={{ returnTo: returnTo ?? current }} />;
}

export function RequireAny({ anyOf }: { anyOf: readonly PermissionId[] }) {
  const { can } = useAuth();
  return anyOf.some(can) ? <Outlet /> : <Forbidden />;
}

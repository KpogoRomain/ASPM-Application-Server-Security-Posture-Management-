import { authorizationState } from "../lib/authorization";
import type { Asset } from "../types/schemas";
import { Badge } from "./data";

export function AuthorizationBadge({ authorization }: { authorization: Asset["authorization"] }) {
  const state = authorizationState(authorization);
  return (
    <div className="space-y-1">
      <Badge tone={state === "valid" ? "good" : state === "expired" ? "bad" : "warn"}>
        {state === "valid" ? "Scan authorization valid" : state === "expired" ? "Scan authorization expired" : "No scan authorization"}
      </Badge>
      <p className="text-sm text-muted-foreground">
        {authorization ? `Reference ${authorization.ref}, expiry ${authorization.expires}. ` : ""}
        Manual ZAP and GVM scans need an authorization with a future expiry date.
      </p>
    </div>
  );
}

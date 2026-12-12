import { Link } from "react-router";
import { useApiQuery, useTimeZone } from "../api/queries";
import { useWrite } from "../api/mutations";
import { Badge, QueryView, Table } from "../components/data";
import { ConfirmButton, ErrorNote } from "../components/forms";
import { formatDateTime } from "../lib/format";
import type { UserSession } from "../types/schemas";

/** The signed-in user's own sessions. Any user may end their own other sessions; no permission is needed. */
export function AccountPage() {
  const timeZone = useTimeZone();
  const query = useApiQuery<UserSession[]>("/auth/sessions");
  const revoke = useWrite<string>((api, id) => api.delete(`/auth/sessions/${encodeURIComponent(id)}`), ["/auth/sessions"]);
  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-semibold">Your sessions</h1>
      <p className="text-sm">If you do not recognise a session, end it and <Link className="underline" to="/password">change your password</Link>.</p>
      <ErrorNote error={revoke.error} />
      <QueryView query={query}>
        {(sessions) => (
          <Table caption="Your sessions" headers={["Started", "Last seen", "Expires", "Browser", "Address", "Actions"]}>
            {sessions.map((s) => (
              <tr key={s.id}>
                <td>{formatDateTime(s.created_at, timeZone)}</td><td>{formatDateTime(s.last_seen_at, timeZone)}</td><td>{formatDateTime(s.expires_at, timeZone)}</td>
                <td className="break-words">{s.user_agent ?? "—"}</td><td>{s.source_ip ?? "—"}</td>
                <td>{s.current ? <Badge tone="good">this session</Badge> : <ConfirmButton label="End session" question="End this session?" disabled={revoke.isPending} onConfirm={() => revoke.mutate(s.id)} />}</td>
              </tr>
            ))}
          </Table>
        )}
      </QueryView>
    </div>
  );
}

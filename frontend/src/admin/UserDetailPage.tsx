import { useState } from "react";
import { Link, useParams } from "react-router";
import { useApiQuery, useTimeZone } from "../api/queries";
import { useWrite } from "../api/mutations";
import { useAuth } from "../auth/AuthProvider";
import { Badge, Details, QueryView, Section, Table } from "../components/data";
import { ConfirmButton, ErrorNote, SuccessNote } from "../components/forms";
import { Button } from "../components/ui/button";
import { Field } from "../components/ui/field";
import { formatDateTime } from "../lib/format";
import type { User, UserSession, UserUpdate } from "../types/schemas";
import { RolePicker } from "./UsersPanel";

function Edit({ user }: { user: User }) {
  const [name, setName] = useState(user.display_name);
  const [roles, setRoles] = useState(user.roles);
  const [done, setDone] = useState(false);
  const save = useWrite<UserUpdate, User>((api, body) => api.patch(`/users/${encodeURIComponent(user.id)}`, body), ["/users"], () => setDone(true));
  const changed = name.trim() !== user.display_name || [...roles].sort().join("|") !== [...user.roles].sort().join("|");
  return (
    <Section title="Edit">
      <form noValidate className="grid max-w-md gap-3" onSubmit={(e) => {
        e.preventDefault();
        setDone(false);
        const body: UserUpdate = {};
        if (name.trim() && name.trim() !== user.display_name) body.display_name = name.trim();
        if ([...roles].sort().join("|") !== [...user.roles].sort().join("|")) body.roles = roles;
        if (Object.keys(body).length) save.mutate(body);
      }}>
        <ErrorNote error={save.error} />
        {done && <SuccessNote>Saved.</SuccessNote>}
        <Field label="Display name" value={name} onChange={(e) => setName(e.target.value)} />
        <RolePicker value={roles} onChange={setRoles} />
        <Button type="submit" disabled={save.isPending || !changed}>Save changes</Button>
      </form>
    </Section>
  );
}

function Sessions({ user, manage, timeZone }: { user: User; manage: boolean; timeZone: string }) {
  const query = useApiQuery<UserSession[]>(`/users/${encodeURIComponent(user.id)}/sessions`);
  const revoke = useWrite<string>((api, sid) => api.delete(`/users/${encodeURIComponent(user.id)}/sessions/${encodeURIComponent(sid)}`), [`/users/${encodeURIComponent(user.id)}/sessions`]);
  return (
    <Section title="Sessions">
      <ErrorNote error={revoke.error} />
      <QueryView query={query}>
        {(sessions) => sessions.length === 0 ? <p>No active sessions.</p> : (
          <Table caption="Sessions" headers={["Started", "Last seen", "Expires", "Browser", "Address", ...(manage ? ["Actions"] : [])]}>
            {sessions.map((s) => (
              <tr key={s.id}>
                <td>{formatDateTime(s.created_at, timeZone)}</td><td>{formatDateTime(s.last_seen_at, timeZone)}</td><td>{formatDateTime(s.expires_at, timeZone)}</td>
                <td className="break-words">{s.user_agent ?? "—"}</td><td>{s.source_ip ?? "—"}</td>
                {manage && <td><ConfirmButton label="Revoke" question="End this session?" disabled={revoke.isPending} onConfirm={() => revoke.mutate(s.id)} /></td>}
              </tr>
            ))}
          </Table>
        )}
      </QueryView>
    </Section>
  );
}

export function UserDetailPage() {
  const { id = "" } = useParams();
  const { can } = useAuth();
  const timeZone = useTimeZone();
  const manage = can("users.manage");
  const query = useApiQuery<User>(`/users/${encodeURIComponent(id)}`);
  const disable = useWrite<void>((api) => api.post(`/users/${encodeURIComponent(id)}/disable`), ["/users"]);
  const reset = useWrite<void>((api) => api.post(`/users/${encodeURIComponent(id)}/mfa/reset`), ["/users"]);
  return (
    <div className="space-y-4">
      <Link className="text-sm underline" to="/admin/users">All users</Link>
      <QueryView query={query}>
        {(u) => (
          <div className="space-y-6">
            <h1 className="break-words text-2xl font-semibold">{u.username}</h1>
            <Details items={[
              ["Name", u.display_name], ["State", <Badge tone={u.active ? "good" : "warn"}>{u.active ? "active" : "disabled"}</Badge>],
              ["Roles", u.roles.join(", ") || "—"], ["Two-factor", u.mfa_enabled ? "On" : "Not set up"],
              ["Created", formatDateTime(u.created_at, timeZone)], ["Last sign-in", formatDateTime(u.last_login_at, timeZone, "Never")],
            ]} />
            {manage && (
              <>
                <Edit key={`${u.display_name}|${u.roles.join(",")}`} user={u} />
                <Section title="Account actions">
                  <ErrorNote error={disable.error ?? reset.error} />
                  {disable.isSuccess && <SuccessNote>The user was disabled and every session was ended.</SuccessNote>}
                  {reset.isSuccess && <SuccessNote>Two-factor was reset. The user must set it up again at the next sign-in.</SuccessNote>}
                  <div className="flex flex-wrap gap-3">
                    {u.active && <ConfirmButton label="Disable user" question="Disable this user and end all their sessions?" disabled={disable.isPending} onConfirm={() => disable.mutate()} />}
                    <ConfirmButton label="Reset two-factor" question="Make this user set up two-factor again?" disabled={reset.isPending} onConfirm={() => reset.mutate()} />
                  </div>
                </Section>
              </>
            )}
            <Sessions user={u} manage={manage} timeZone={timeZone} />
          </div>
        )}
      </QueryView>
    </div>
  );
}

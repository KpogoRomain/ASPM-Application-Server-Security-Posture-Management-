import { useState } from "react";
import { Link, useSearchParams } from "react-router";
import { useApiQuery, useTimeZone } from "../api/queries";
import { useWrite } from "../api/mutations";
import { useAuth } from "../auth/AuthProvider";
import { Badge, QueryView, Section, Table } from "../components/data";
import { Filters, Pagination, type FilterDef } from "../components/Filters";
import { CheckField, ErrorNote, SuccessNote } from "../components/forms";
import { Button } from "../components/ui/button";
import { Field } from "../components/ui/field";
import { formatDateTime } from "../lib/format";
import { lines } from "../lib/forms";
import { listQuery, USER_FILTERS } from "../lib/listQuery";
import type { Role, User, UserCreate } from "../types/schemas";

const filters: FilterDef[] = [
  { key: "q", label: "Search" },
  { key: "active", label: "State", options: [["true", "Active"], ["false", "Disabled"]] },
  { key: "role", label: "Role" },
  { key: "sort", label: "Sort", options: [["username", "Username"], ["-created_at", "Newest"], ["-last_login_at", "Last sign-in"]] },
];

/** Role choices: a checklist when the roles can be read, otherwise one role name per line. */
export function RolePicker({ value, onChange }: { value: string[]; onChange: (roles: string[]) => void }) {
  const { can } = useAuth();
  const roles = useApiQuery<Role[]>("/roles", undefined, can("roles.read"));
  const known = roles.data?.data;
  if (known) {
    return (
      <fieldset className="space-y-1">
        <legend className="text-sm font-medium">Roles</legend>
        {known.map((r) => (
          <CheckField key={r.id} label={r.name} hint={r.description || undefined} checked={value.includes(r.name)}
                      onChange={(e) => onChange(e.target.checked ? [...value, r.name] : value.filter((v) => v !== r.name))} />
        ))}
      </fieldset>
    );
  }
  return (
    <div className="space-y-1">
      <label htmlFor="role-lines" className="block text-sm font-medium">Roles (one name per line)</label>
      <textarea id="role-lines" rows={3} className="w-full rounded-md border border-border bg-background px-3 py-2" value={value.join("\n")} onChange={(e) => onChange(lines(e.target.value))} />
    </div>
  );
}

function CreateUser() {
  const [form, setForm] = useState({ username: "", display_name: "", initial_password: "" });
  const [roles, setRoles] = useState<string[]>([]);
  const [problems, setProblems] = useState<Record<string, string>>({});
  const [created, setCreated] = useState<string | null>(null);
  const create = useWrite<UserCreate, User>((api, body) => api.post("/users", body), ["/users"], (u) => { setCreated(u.username); setForm({ username: "", display_name: "", initial_password: "" }); setRoles([]); });
  const bind = (key: keyof typeof form) => ({ value: form[key], onChange: (e: { target: { value: string } }) => setForm({ ...form, [key]: e.target.value }), error: problems[key] });
  return (
    <Section title="Add a user">
      <form noValidate className="grid max-w-md gap-3" onSubmit={(e) => {
        e.preventDefault();
        const next: Record<string, string> = {};
        for (const key of ["username", "display_name", "initial_password"] as const) if (!form[key].trim()) next[key] = "Required.";
        setProblems(next);
        setCreated(null);
        if (Object.keys(next).length === 0) create.mutate({ username: form.username.trim(), display_name: form.display_name.trim(), initial_password: form.initial_password, roles });
      }}>
        <ErrorNote error={create.error} />
        {created && <SuccessNote>User {created} was created. They must choose a new password at their first sign-in.</SuccessNote>}
        <Field label="Username" autoComplete="off" {...bind("username")} />
        <Field label="Display name" autoComplete="off" {...bind("display_name")} />
        <Field label="Initial password" type="password" autoComplete="new-password" hint="Share it through a separate channel. It cannot be shown again." {...bind("initial_password")} />
        <RolePicker value={roles} onChange={setRoles} />
        <Button type="submit" disabled={create.isPending}>Create user</Button>
      </form>
    </Section>
  );
}

export function UsersPanel() {
  const [params] = useSearchParams();
  const { can } = useAuth();
  const timeZone = useTimeZone();
  const query = useApiQuery<User[]>("/users", listQuery(params, USER_FILTERS));
  return (
    <div className="space-y-4">
      {can("users.manage") && <CreateUser />}
      <Filters filters={filters} />
      <QueryView query={query}>
        {(users, meta) => (
          <>
            {users.length === 0 ? <p>No users match.</p> : (
              <Table caption="Users" headers={["Username", "Name", "Roles", "State", "Two-factor", "Last sign-in"]}>
                {users.map((u) => (
                  <tr key={u.id}>
                    <td><Link className="underline" to={`/admin/users/${encodeURIComponent(u.id)}`}>{u.username}</Link></td>
                    <td>{u.display_name}</td><td>{u.roles.join(", ") || "—"}</td>
                    <td><Badge tone={u.active ? "good" : "warn"}>{u.active ? "active" : "disabled"}</Badge></td>
                    <td>{u.mfa_enabled ? "On" : "Not set up"}</td>
                    <td>{formatDateTime(u.last_login_at, timeZone, "Never")}</td>
                  </tr>
                ))}
              </Table>
            )}
            <Pagination meta={meta} />
          </>
        )}
      </QueryView>
    </div>
  );
}

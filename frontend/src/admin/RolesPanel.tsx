import { useState } from "react";
import { useApiQuery } from "../api/queries";
import { useWrite } from "../api/mutations";
import { useAuth } from "../auth/AuthProvider";
import { Badge, QueryView, Section, Table } from "../components/data";
import { CheckField, ErrorNote, SuccessNote } from "../components/forms";
import { Button } from "../components/ui/button";
import { Field } from "../components/ui/field";
import type { Permission, Role, RoleWrite } from "../types/schemas";

/** Reserved permissions are shown so nobody wonders where they are, but they cannot be granted. */
export function PermissionChecklist({ permissions, value, onChange }: { permissions: Permission[]; value: string[]; onChange: (ids: string[]) => void }) {
  return (
    <fieldset className="grid gap-1 sm:grid-cols-2">
      <legend className="text-sm font-medium">Permissions</legend>
      {permissions.map((p) => (
        <CheckField key={p.id} label={p.id} disabled={p.status === "reserved"}
          hint={p.status === "reserved" ? "Reserved: not available in this version." : p.note}
          checked={value.includes(p.id)} onChange={(e) => onChange(e.target.checked ? [...value, p.id] : value.filter((v) => v !== p.id))} />
      ))}
    </fieldset>
  );
}

function RoleForm({ role, permissions, onClose }: { role: Role | null; permissions: Permission[]; onClose: () => void }) {
  const active = new Set(permissions.filter((p) => p.status === "active").map((p) => p.id));
  const [name, setName] = useState(role?.name ?? "");
  const [description, setDescription] = useState(role?.description ?? "");
  const [granted, setGranted] = useState((role?.permissions ?? []).filter((p) => active.has(p)));
  const [problem, setProblem] = useState<string | null>(null);
  const [done, setDone] = useState(false);
  const save = useWrite<RoleWrite>((api, body) => (role ? api.patch(`/roles/${encodeURIComponent(role.id)}`, body) : api.post("/roles", body)), ["/roles"], () => { setDone(true); if (!role) { setName(""); setDescription(""); setGranted([]); } });
  return (
    <Section title={role ? `Edit role ${role.name}` : "Add a role"}>
      <form noValidate className="grid gap-3" onSubmit={(e) => {
        e.preventDefault();
        setDone(false);
        if (!name.trim()) { setProblem("Required."); return; }
        setProblem(null);
        save.mutate({ name: name.trim(), description: description.trim(), permissions: granted });
      }}>
        <ErrorNote error={save.error} />
        {done && <SuccessNote>Saved.</SuccessNote>}
        <div className="grid max-w-md gap-3">
          <Field label="Name" value={name} disabled={role?.system === true} hint={role?.system ? "System roles keep their name." : undefined}
                 onChange={(e) => setName(e.target.value)} error={problem ?? undefined} />
          <Field label="Description" value={description} onChange={(e) => setDescription(e.target.value)} />
        </div>
        <PermissionChecklist permissions={permissions} value={granted} onChange={setGranted} />
        <div className="flex gap-2"><Button type="submit" disabled={save.isPending}>Save role</Button><Button variant="ghost" onClick={onClose}>Close</Button></div>
      </form>
    </Section>
  );
}

export function RolesPanel() {
  const { can } = useAuth();
  const roles = useApiQuery<Role[]>("/roles");
  const permissions = useApiQuery<Permission[]>("/permissions");
  const [editing, setEditing] = useState<Role | "new" | null>(null);
  const manage = can("roles.manage");
  return (
    <div className="space-y-4">
      {manage && <Button onClick={() => setEditing("new")}>Add a role</Button>}
      {manage && editing && permissions.data && (
        <RoleForm key={editing === "new" ? "new" : editing.id} role={editing === "new" ? null : editing} permissions={permissions.data.data} onClose={() => setEditing(null)} />
      )}
      <QueryView query={roles}>
        {(list) => (
          <Table caption="Roles" headers={["Role", "Description", "Permissions", ...(manage ? ["Actions"] : [])]}>
            {list.map((r) => (
              <tr key={r.id}>
                <td>{r.name} {r.system && <Badge>system</Badge>}</td><td>{r.description || "—"}</td>
                <td className="break-words">{r.permissions.join(", ") || "—"}</td>
                {manage && <td><Button variant="ghost" aria-label={`Edit ${r.name}`} onClick={() => setEditing(r)}>Edit</Button></td>}
              </tr>
            ))}
          </Table>
        )}
      </QueryView>
    </div>
  );
}

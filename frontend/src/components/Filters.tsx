import { useId, type FormEvent } from "react";
import { useSearchParams } from "react-router";
import { PAGE_SIZE, withParam } from "../lib/listQuery";
import type { ListMeta } from "../types/schemas";
import { Button } from "./ui/button";

export interface FilterDef { key: string; label: string; options?: [value: string, text: string][] }

const control = "min-h-10 w-full rounded-md border border-border bg-background px-2 text-sm";

/** Filter state lives in the address bar. Choices apply at once; typed text applies on submit. */
export function Filters({ filters }: { filters: FilterDef[] }) {
  const [params, setParams] = useSearchParams();
  const id = useId();
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    let next = params;
    for (const f of filters) if (!f.options) next = withParam(next, f.key, String(form.get(f.key) ?? "").trim());
    setParams(next);
  };
  return (
    <form onSubmit={submit} className="grid gap-3 sm:grid-cols-3 lg:grid-cols-5" aria-label="Filters">
      {filters.map((f) => (
        <div key={f.key} className="space-y-1">
          <label htmlFor={`${id}-${f.key}`} className="block text-sm">{f.label}</label>
          {f.options ? (
            <select id={`${id}-${f.key}`} name={f.key} className={control} value={params.get(f.key) ?? ""}
                    onChange={(e) => setParams(withParam(params, f.key, e.target.value))}>
              <option value="">{f.key === "sort" ? "Default" : "Any"}</option>
              {f.options.map(([value, text]) => <option key={value} value={value}>{text}</option>)}
            </select>
          ) : (
            <input key={params.get(f.key) ?? ""} id={`${id}-${f.key}`} name={f.key} className={control} defaultValue={params.get(f.key) ?? ""} />
          )}
        </div>
      ))}
      <div className="flex items-end gap-2">
        <Button type="submit">Apply</Button>
        <Button variant="ghost" onClick={() => setParams({})}>Clear</Button>
      </div>
    </form>
  );
}

export function Pagination({ meta }: { meta: Partial<ListMeta> }) {
  const [params, setParams] = useSearchParams();
  const page = meta.page ?? 1;
  const pages = Math.max(1, Math.ceil((meta.total ?? 0) / (meta.page_size || PAGE_SIZE)));
  const go = (to: number) => setParams(withParam(params, "page", String(to)));
  return (
    <nav aria-label="Pagination" className="flex items-center gap-3 text-sm">
      <Button variant="ghost" disabled={page <= 1} onClick={() => go(page - 1)}>Previous</Button>
      <span>Page {page} of {pages}</span>
      <Button variant="ghost" disabled={page >= pages} onClick={() => go(page + 1)}>Next</Button>
    </nav>
  );
}

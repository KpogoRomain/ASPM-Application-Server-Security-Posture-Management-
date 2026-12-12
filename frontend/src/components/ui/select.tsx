import { useId, type ComponentProps } from "react";

type Props = ComponentProps<"select"> & { label: string; error?: string; hint?: string };

export function SelectField({ label, error, hint, children, ...props }: Props) {
  const id = useId();
  const noteId = `${id}-note`;
  return (
    <div className="space-y-1">
      <label htmlFor={id} className="block text-sm font-medium">{label}</label>
      <select id={id} aria-invalid={error ? true : undefined} aria-describedby={error || hint ? noteId : undefined}
              className="min-h-10 w-full rounded-md border border-border bg-background px-2 text-base" {...props}>
        {children}
      </select>
      {(error || hint) && <p id={noteId} className={error ? "text-sm text-danger" : "text-sm text-muted-foreground"}>{error ?? hint}</p>}
    </div>
  );
}

import { useId, type ComponentProps } from "react";

type Props = ComponentProps<"input"> & { label: string; error?: string; hint?: string };

/** Labelled input; the ref prop (React 19) lets react-hook-form register it. */
export function Field({ label, error, hint, ...props }: Props) {
  const id = useId();
  const noteId = `${id}-note`;
  return (
    <div className="space-y-1">
      <label htmlFor={id} className="block text-sm font-medium">{label}</label>
      <input
        id={id}
        aria-invalid={error ? true : undefined}
        aria-describedby={error || hint ? noteId : undefined}
        className="min-h-10 w-full rounded-md border border-border bg-background px-3 text-base"
        {...props}
      />
      {(error || hint) && (
        <p id={noteId} className={error ? "text-sm text-danger" : "text-sm text-muted-foreground"}>{error ?? hint}</p>
      )}
    </div>
  );
}

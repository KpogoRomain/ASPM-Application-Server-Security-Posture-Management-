import { useEffect, useId, useRef, useState, type ComponentProps, type ReactNode } from "react";
import { Link } from "react-router";
import { describeError } from "../api/errors";
import { detailLines } from "../lib/forms";
import { Button } from "./ui/button";
import { cn } from "./ui/cn";

export function ErrorNote({ error }: { error: unknown }) {
  if (!error) return null;
  const lines = detailLines(error);
  return (
    <div role="alert" className="rounded-md border border-danger p-3 text-sm text-danger">
      <p>{describeError(error)}</p>
      {lines.length > 0 && <ul className="list-disc pl-5">{lines.map((l) => <li key={l}>{l}</li>)}</ul>}
    </div>
  );
}

export function SuccessNote({ children }: { children: ReactNode }) {
  return <p role="status" className="rounded-md border border-success p-3 text-sm text-success">{children}</p>;
}

/**
 * A destructive action needs a second, explicit click. Focus moves to the safe choice ("Keep") when the question
 * appears, and returns to the first button afterwards, so keyboard users never lose their place.
 */
export function ConfirmButton({ label, question, onConfirm, disabled }: {
  label: string; question: string; onConfirm: () => void; disabled?: boolean;
}) {
  const [asking, setAsking] = useState(false);
  const trigger = useRef<HTMLButtonElement>(null);
  const keep = useRef<HTMLButtonElement>(null);
  const moved = useRef(false);
  useEffect(() => {
    if (asking) { keep.current?.focus(); moved.current = true; }
    else if (moved.current) { trigger.current?.focus(); moved.current = false; }
  }, [asking]);
  if (!asking) return <Button ref={trigger} variant="ghost" disabled={disabled} onClick={() => setAsking(true)}>{label}</Button>;
  return (
    <span role="group" aria-label={label} className="inline-flex flex-wrap items-center gap-2"
          onKeyDown={(e) => { if (e.key === "Escape") setAsking(false); }}>
      <span className="text-sm">{question}</span>
      <Button disabled={disabled} onClick={() => { setAsking(false); onConfirm(); }}>Yes, {label.toLowerCase()}</Button>
      <Button ref={keep} variant="ghost" onClick={() => setAsking(false)}>Keep</Button>
    </span>
  );
}

/** Links to sub-pages; the caller says which one is current, and it is marked for assistive technology. */
export function TabLinks({ label, items }: { label: string; items: { to: string; text: string; current: boolean }[] }) {
  return (
    <nav aria-label={label} className="flex flex-wrap gap-2">
      {items.map((i) => (
        <Link key={i.to} to={i.to} aria-current={i.current ? "page" : undefined}
          className={cn("rounded-md border border-border px-3 py-2 text-sm hover:bg-muted", i.current && "bg-muted font-semibold")}>
          {i.text}
        </Link>
      ))}
    </nav>
  );
}

export function CheckField({ label, hint, ...props }: { label: string; hint?: string } & ComponentProps<"input">) {
  return (
    <label className="flex items-start gap-2 text-sm">
      <input type="checkbox" className="mt-1 h-4 w-4" {...props} />
      <span>{label}{hint && <span className="block text-muted-foreground">{hint}</span>}</span>
    </label>
  );
}

export function TextArea({ label, hint, ...props }: { label: string; hint?: string } & ComponentProps<"textarea">) {
  const id = useId();
  return (
    <div className="space-y-1">
      <label htmlFor={id} className="block text-sm font-medium">{label}</label>
      <textarea id={id} rows={3} className="w-full rounded-md border border-border bg-background px-3 py-2 text-base" {...props} />
      {hint && <p className="text-sm text-muted-foreground">{hint}</p>}
    </div>
  );
}

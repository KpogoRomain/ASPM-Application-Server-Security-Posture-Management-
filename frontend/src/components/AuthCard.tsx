import type { ReactNode } from "react";
import { describeError } from "../api/errors";

export function AuthCard({ title, children }: { title: string; children: ReactNode }) {
  return (
    <main className="grid min-h-screen place-items-center p-4">
      <section className="w-full max-w-sm space-y-4 rounded-lg border border-border bg-card p-6">
        <h1 className="text-xl font-semibold">{title}</h1>
        {children}
      </section>
    </main>
  );
}

export function FormError({ error }: { error: unknown }) {
  if (!error) return null;
  return <p role="alert" className="rounded-md border border-danger p-3 text-sm text-danger">{describeError(error)}</p>;
}

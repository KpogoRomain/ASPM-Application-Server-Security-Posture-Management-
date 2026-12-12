export function Placeholder({ title, step }: { title: string; step: string }) {
  return (
    <>
      <h1 className="text-2xl font-semibold">{title}</h1>
      <p className="mt-2 text-muted-foreground">This page arrives in step {step}. No data is shown yet.</p>
    </>
  );
}

export function Forbidden() {
  return (
    <>
      <h1 className="text-2xl font-semibold">No access</h1>
      <p className="mt-2 text-muted-foreground">Your account does not have permission to view this page.</p>
    </>
  );
}

export function NotFound() {
  return <h1 className="text-2xl font-semibold">Page not found</h1>;
}

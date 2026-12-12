import { useEffect, useState } from "react";
import { AuthCard } from "../components/AuthCard";
import { Button } from "../components/ui/button";

export function RecoveryCodes({ codes, busy, onDone }: { codes: string[]; busy: boolean; onDone: () => void }) {
  const [saved, setSaved] = useState(false);
  useEffect(() => {
    const warn = (event: BeforeUnloadEvent) => { event.preventDefault(); };
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, []);
  return (
    <AuthCard title="Recovery codes">
      <p className="text-sm">Save these now. They are shown only once, and each one works once.</p>
      <ul className="grid grid-cols-2 gap-2 rounded-md bg-muted p-3 font-mono text-sm">
        {codes.map((code) => <li key={code} className="break-all">{code}</li>)}
      </ul>
      <label className="flex items-center gap-2 text-sm">
        <input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} />
        I have saved my recovery codes
      </label>
      <Button className="w-full" disabled={!saved || busy} onClick={onDone}>Continue</Button>
    </AuthCard>
  );
}

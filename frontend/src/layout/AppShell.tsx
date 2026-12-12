import { useMutation } from "@tanstack/react-query";
import { Suspense, useEffect, useRef, useState } from "react";
import { Link, NavLink, Outlet, useLocation } from "react-router";
import { useAuth } from "../auth/AuthProvider";
import { Button } from "../components/ui/button";
import { cn } from "../components/ui/cn";
import { FormError } from "../components/AuthCard";
import { ErrorBoundary } from "../components/status";
import { visibleNav } from "./navigation";

export function AppShell() {
  const { session, signOut } = useAuth();
  const me = session.kind === "session" ? session.me : null;
  const [open, setOpen] = useState(false);
  const { pathname } = useLocation();
  const main = useRef<HTMLElement>(null);
  const previous = useRef(pathname);
  const out = useMutation({ mutationFn: signOut });

  // Each page names itself in the browser title (WCAG 2.4.2): follow the first heading in the main area.
  useEffect(() => {
    const node = main.current;
    if (!node) return;
    const update = () => {
      const heading = node.querySelector("h1")?.textContent?.trim();
      document.title = heading ? `${heading} - ASPM Console` : "ASPM Console";
    };
    update();
    const observer = new MutationObserver(update);
    observer.observe(node, { childList: true, subtree: true, characterData: true });
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    if (previous.current === pathname) return;
    previous.current = pathname;
    setOpen(false);
    main.current?.focus();
  }, [pathname]);

  return (
    <div className="min-h-screen md:grid md:grid-cols-[15rem_1fr]">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:z-10 focus:bg-card focus:p-3">Skip to content</a>
      <header className="border-b border-border bg-card p-4 md:border-r md:border-b-0"
              onKeyDown={(e) => { if (e.key === "Escape") setOpen(false); }}>
        <div className="flex items-center justify-between">
          <span className="font-semibold">ASPM Console</span>
          <Button variant="ghost" className="md:hidden" aria-expanded={open} aria-controls="main-nav" onClick={() => setOpen(!open)}>Menu</Button>
        </div>
        <div id="main-nav" className={cn("mt-4 space-y-4 md:block", open ? "block" : "hidden")}>
          <nav aria-label="Main">
            <ul className="space-y-1">
              {visibleNav(me?.permissions ?? []).map((item) => (
                <li key={item.path}>
                  <NavLink to={item.path} end={item.path === "/"}
                    className={({ isActive }) => cn("block rounded-md px-3 py-2 text-sm hover:bg-muted", isActive && "bg-muted font-semibold")}>
                    {item.label}
                  </NavLink>
                </li>
              ))}
            </ul>
          </nav>
          <div className="space-y-2 border-t border-border pt-4 text-sm">
            {me && <p className="break-all text-muted-foreground">{me.display_name || me.username}</p>}
            <Link className="block underline" to="/account">Your sessions</Link>
            <Link className="block underline" to="/password">Change password</Link>
            <Button variant="ghost" disabled={out.isPending} onClick={() => out.mutate()}>Sign out</Button>
            <FormError error={out.error} />
          </div>
        </div>
      </header>
      <main id="main" ref={main} tabIndex={-1} className="min-w-0 p-4 md:p-8"><ErrorBoundary resetKey={pathname}><Suspense fallback={<p role="status">Loading…</p>}><Outlet /></Suspense></ErrorBoundary></main>
    </div>
  );
}

import { Component, useEffect, useState, type ErrorInfo, type ReactNode } from "react";
import { Button } from "./ui/button";

/** True while the browser reports a network connection. */
export function useOnline(): boolean {
  const [online, setOnline] = useState(() => globalThis.navigator?.onLine !== false);
  useEffect(() => {
    const up = () => setOnline(true);
    const down = () => setOnline(false);
    window.addEventListener("online", up);
    window.addEventListener("offline", down);
    return () => { window.removeEventListener("online", up); window.removeEventListener("offline", down); };
  }, []);
  return online;
}

export function OfflineBanner() {
  if (useOnline()) return null;
  return (
    <p role="alert" className="border-b border-warning bg-card p-2 text-center text-sm text-warning">
      You are offline. What you see may be out of date, and changes cannot be saved until the connection is back.
    </p>
  );
}

interface BoundaryProps { children: ReactNode; /** A new value clears the error, for example the current page. */ resetKey?: unknown }

/** Catches a failure while drawing a page, so one broken page never leaves a blank screen. */
export class ErrorBoundary extends Component<BoundaryProps, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() { return { failed: true }; }
  componentDidCatch(error: Error, info: ErrorInfo) {
    // Kept in the browser console only; nothing is sent anywhere.
    console.error("Page failed to render", error, info.componentStack);
  }
  componentDidUpdate(previous: BoundaryProps) {
    if (this.state.failed && previous.resetKey !== this.props.resetKey) this.setState({ failed: false });
  }
  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <div role="alert" className="mx-auto max-w-md space-y-3 p-6 text-center">
        <h1 className="text-2xl font-semibold">Something went wrong</h1>
        <p className="text-sm text-muted-foreground">This page could not be shown. Your data is safe. Reload the page, or use the menu to go somewhere else.</p>
        <Button onClick={() => window.location.reload()}>Reload page</Button>
      </div>
    );
  }
}

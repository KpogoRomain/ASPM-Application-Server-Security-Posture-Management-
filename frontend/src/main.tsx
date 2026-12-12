import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router";
import { api } from "./api/instance";
import { App } from "./App";
import { AuthProvider } from "./auth/AuthProvider";
import "./index.css";

const queryClient = new QueryClient({
  // networkMode "always": while offline a request fails and shows its error, instead of waiting silently.
  defaultOptions: { queries: { retry: false, networkMode: "always" }, mutations: { retry: false, networkMode: "always" } },
});

// Both conditions: a production build never contains or starts the mock server.
const useMocks = import.meta.env.DEV && import.meta.env.VITE_USE_MOCKS === "true";

async function boot() {
  if (useMocks) await (await import("./mocks/browser")).startMocks();
  createRoot(document.getElementById("root")!).render(
    <StrictMode>
      {useMocks && <p role="note" className="bg-warning p-1 text-center text-sm text-black">MOCK DATA: development only</p>}
      <QueryClientProvider client={queryClient}>
        <AuthProvider api={api}>
          <BrowserRouter><App /></BrowserRouter>
        </AuthProvider>
      </QueryClientProvider>
    </StrictMode>,
  );
}

void boot();

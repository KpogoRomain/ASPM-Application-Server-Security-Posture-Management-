/// <reference types="vitest/config" />
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig, loadEnv } from "vite";
import { mockWorkerPlugin } from "./scripts/dist-guard.mjs";

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "");
  return {
    // The mock worker lives in dev-worker/, never in public/, and is served in development only.
    plugins: [react(), tailwindcss(), mockWorkerPlugin("dev-worker")],
    // Built files go to /static/, not /assets/: the app has its own pages at /assets and /assets/<name>,
    // and the proxy serves /static/* as files.
    build: { assetsDir: "static" },
    server: {
      // Same origin for the browser, so session and CSRF cookies work in development.
      proxy: { "/api": { target: env.API_PROXY_TARGET || "http://127.0.0.1:8000" } },
    },
    test: { environment: "jsdom", setupFiles: ["./src/test/setup.ts"], restoreMocks: true },
  };
});

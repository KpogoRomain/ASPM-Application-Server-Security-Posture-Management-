// Keeps development-only mock files out of a production build. Plain JavaScript (types in dist-guard.d.mts)
// so the build script, vite.config.ts and the tests share one implementation.
import { existsSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";

export const WORKER_FILE = "mockServiceWorker.js";
/** Text that only the development mock server writes. */
export const MOCK_MARKERS = ["MOCK DATA: development only", "mockServiceWorker", "Mock Service Worker"];

function walk(dir) {
  const files = [];
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) files.push(...walk(path));
    else files.push(path);
  }
  return files;
}

/** Problems found in a build directory; an empty list means it is clean. */
export function findMockTraces(dist) {
  if (!existsSync(dist)) return [`${dist} does not exist`];
  const problems = [];
  // /assets is an app route (asset list and pages); a build folder of that name would be served as files instead.
  if (existsSync(join(dist, "assets"))) problems.push("assets/: built files must go to static/, because /assets/* is an app page");
  for (const file of walk(dist)) {
    const name = relative(dist, file);
    if (file.endsWith(WORKER_FILE)) problems.push(`${name}: the mock service worker must not be in a production build`);
    if (!/\.(js|mjs|css|html|map|json|txt|webmanifest)$/.test(file)) continue;
    const text = readFileSync(file, "utf8");
    for (const marker of MOCK_MARKERS) if (text.includes(marker)) problems.push(`${name}: contains "${marker}"`);
  }
  return problems;
}

/** Vite plugin. In development it serves the worker from `workerDir`; in a build it deletes any copy of it. */
export function mockWorkerPlugin(workerDir) {
  let outDir = "dist";
  return {
    name: "aspm-mock-worker",
    configResolved(config) { outDir = resolve(config.root ?? ".", config.build.outDir); },
    configureServer(server) {
      server.middlewares.use(`/${WORKER_FILE}`, (_req, res, next) => {
        const file = join(workerDir, WORKER_FILE);
        if (!existsSync(file)) return next();
        res.setHeader("Content-Type", "text/javascript");
        res.end(readFileSync(file));
      });
    },
    // A copy in public/ (from an older `msw init public`) is copied into the build; remove it again.
    closeBundle() { removeWorker(outDir); },
  };
}

export function removeWorker(outDir) {
  rmSync(join(outDir, WORKER_FILE), { force: true });
}

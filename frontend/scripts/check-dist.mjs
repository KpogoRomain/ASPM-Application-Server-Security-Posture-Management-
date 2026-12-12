// Run after `vite build`: fails when the production build contains development-only mock files.
import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { findMockTraces } from "./dist-guard.mjs";

const dist = resolve(process.argv[2] ?? "dist");
const problems = findMockTraces(dist);
// The app has pages at /assets and /assets/<name>: built files must never be served from a folder called "assets".
if (existsSync(resolve(dist, "assets"))) {
  problems.push("dist/assets exists: it would collide with the app's /assets pages (build.assetsDir must be 'static')");
}
if (problems.length > 0) {
  console.error(`dist check failed:\n- ${problems.join("\n- ")}`);
  process.exit(1);
}
console.log("dist check passed: no mock worker or mock server code in the build.");

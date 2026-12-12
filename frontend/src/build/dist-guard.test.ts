// @vitest-environment node
import { existsSync, readFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { findMockTraces, mockWorkerPlugin, removeWorker, WORKER_FILE } from "../../scripts/dist-guard.mjs";

const made: string[] = [];
function fakeDist(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "aspm-dist-"));
  made.push(dir);
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(join(dir, name, ".."), { recursive: true });
    writeFileSync(join(dir, name), text);
  }
  return dir;
}
afterEach(() => { for (const dir of made.splice(0)) rmSync(dir, { recursive: true, force: true }); });

describe("production build guard", () => {
  it("passes a build without mock files", () => {
    expect(findMockTraces(fakeDist({ "index.html": "<div id=root></div>", "static/index-1.js": "console.log(1)" }))).toEqual([]);
  });

  it("flags the mock service worker file wherever it is", () => {
    const dist = fakeDist({ "index.html": "x", [WORKER_FILE]: "// worker" });
    expect(findMockTraces(dist).join("\n")).toContain(WORKER_FILE);
    expect(findMockTraces(fakeDist({ [`sub/${WORKER_FILE}`]: "x" })).length).toBe(1);
  });

  it("flags mock code inside a bundle", () => {
    expect(findMockTraces(fakeDist({ "static/a.js": 'p("MOCK DATA: development only")' })).length).toBe(1);
  });

  it("fails when built files are in assets/, which is an app route", () => {
    expect(findMockTraces(fakeDist({ "index.html": "x", "assets/index-1.js": "1" })).join("\n")).toContain("assets/");
    expect(findMockTraces(fakeDist({ "index.html": "x", "static/index-1.js": "1" }))).toEqual([]);
  });

  it("builds into static/", () => {
    expect(readFileSync(resolve(process.cwd(), "vite.config.ts"), "utf8")).toMatch(/assetsDir:\s*"static"/);
  });

  it("fails when there is no build to check", () => {
    expect(findMockTraces(join(tmpdir(), "aspm-no-such-dist")).length).toBe(1);
  });

  it("the build step removes a worker that was copied from public/", () => {
    const dist = fakeDist({ "index.html": "x", [WORKER_FILE]: "// worker" });
    removeWorker(dist);
    expect(existsSync(join(dist, WORKER_FILE))).toBe(false);
    expect(findMockTraces(dist)).toEqual([]);
  });

  it("the plugin cleans the configured output directory when the bundle is closed", () => {
    const dist = fakeDist({ [WORKER_FILE]: "// worker" });
    const plugin = mockWorkerPlugin("dev-worker");
    plugin.configResolved({ build: { outDir: dist } });
    plugin.closeBundle();
    expect(existsSync(join(dist, WORKER_FILE))).toBe(false);
  });

  // `npm run build` runs the same check on the real output. This one covers a dist/ left from an earlier build.
  it.skipIf(!existsSync(resolve(process.cwd(), "dist")))("the real dist/ is clean", () => {
    expect(findMockTraces(resolve(process.cwd(), "dist"))).toEqual([]);
  });
});

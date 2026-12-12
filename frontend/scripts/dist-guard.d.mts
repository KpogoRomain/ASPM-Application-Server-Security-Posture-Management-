export const WORKER_FILE: string;
export const MOCK_MARKERS: string[];
export function findMockTraces(dist: string): string[];
export function removeWorker(outDir: string): void;
/** A Vite plugin; typed by the members this project uses so tests can call them directly. */
export function mockWorkerPlugin(workerDir: string): {
  name: string;
  configResolved(config: { root?: string; build: { outDir: string } }): void;
  configureServer(server: { middlewares: { use(path: string, handler: (req: unknown, res: any, next: () => void) => void): void } }): void;
  closeBundle(): void;
};

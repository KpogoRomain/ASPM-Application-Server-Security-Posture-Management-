import { setupWorker } from "msw/browser";
import { createHandlers } from "./handlers";
import { MOCK_CSRF } from "./mockApi";

export async function startMocks() {
  document.cookie = `aspm_csrf=${MOCK_CSRF}; Path=/; SameSite=Lax`;
  await setupWorker(...createHandlers()).start({ onUnhandledRequest: "bypass" });
}

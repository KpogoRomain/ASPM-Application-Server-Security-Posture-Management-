import { http, HttpResponse } from "msw";
import { createMockApi } from "./mockApi";

export function createHandlers() {
  const handle = createMockApi();
  return [
    http.all("*/api/v1/*", async ({ request }) => {
      const url = new URL(request.url);
      const path = url.pathname.replace(/^.*\/api\/v1/, "");
      const text = await request.text();
      const result = handle({
        method: request.method, path, query: url.searchParams, body: text ? JSON.parse(text) : undefined,
        csrf: request.headers.get("X-CSRF-Token"), lastEventId: request.headers.get("Last-Event-ID"),
      });
      if (result.sse !== undefined) return new HttpResponse(result.sse, { headers: { "Content-Type": "text/event-stream", "Cache-Control": "no-store" } });
      if (result.file) return new HttpResponse(result.file.text, { headers: { "Content-Type": result.file.type, "Content-Disposition": "attachment" } });
      if (result.status === 204) return new HttpResponse(null, { status: 204 });
      const requestId = (result.body as any)?.meta?.request_id ?? (result.body as any)?.error?.request_id;
      return HttpResponse.json(result.body as any, { status: result.status, headers: { "X-Request-ID": requestId } });
    }),
  ];
}

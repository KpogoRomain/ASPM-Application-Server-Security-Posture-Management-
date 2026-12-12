import { createApiClient } from "../api/client";
import { createMockApi, MOCK_CSRF, type MockRequest, type MockResponse } from "../mocks/mockApi";

/** The real client wired to the mock API without a network. */
export function mockClient(
  observe?: (request: MockRequest, response: MockResponse) => void,
  /** Replace the answer to a request, for example to simulate an expired session or a source outage. */
  override?: (request: MockRequest) => MockResponse | undefined,
) {
  const handle = createMockApi();
  const fetchImpl = (async (url: any, init: any) => {
    const parsed = new URL(String(url), "http://mock.test");
    const request: MockRequest = {
      method: init.method, path: parsed.pathname.replace("/api/v1", ""), query: parsed.searchParams,
      body: init.body ? JSON.parse(init.body) : undefined, csrf: init.headers["X-CSRF-Token"], lastEventId: init.headers["Last-Event-ID"] ?? null,
    };
    const result = override?.(request) ?? handle(request);
    observe?.(request, result);
    if (result.sse !== undefined) return new Response(result.sse, { status: 200, headers: { "Content-Type": "text/event-stream" } });
    return new Response(result.status === 204 ? null : JSON.stringify(result.body), { status: result.status });
  }) as typeof fetch;
  return createApiClient({ fetchImpl, readCookies: () => `aspm_csrf=${MOCK_CSRF}` });
}

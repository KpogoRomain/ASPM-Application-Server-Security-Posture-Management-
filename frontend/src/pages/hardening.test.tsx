import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { readFileSync } from "node:fs";
import { useState, type ReactElement } from "react";
import { describe, expect, it, vi } from "vitest";
import { ConfirmButton } from "../components/forms";
import { OfflineBanner, ErrorBoundary } from "../components/status";
import { SeverityBadge } from "../components/findings";
import { flagOn } from "../lib/flags";
import { setupSchema } from "./SetupPage";
import type { MockRequest, MockResponse } from "../mocks/mockApi";
import { expectAccessible } from "../test/axe";
import { signIn, start } from "../test/app";
import { mockClient } from "../test/mockFetch";

type User = ReturnType<typeof userEvent.setup>;

/** Press Tab until the focused element satisfies `match`; fails if it is never reached (a keyboard trap or gap). */
async function tabTo(user: User, match: (el: Element) => boolean, limit = 80) {
  for (let i = 0; i < limit; i += 1) {
    await user.tab();
    if (document.activeElement && match(document.activeElement)) return document.activeElement;
  }
  throw new Error("Not reachable with the Tab key");
}
const isButton = (name: string) => (el: Element) => el.tagName === "BUTTON" && el.textContent?.trim() === name;

const unauthenticated = (): MockResponse =>
  ({ status: 401, body: { error: { code: "UNAUTHENTICATED", message: "Your session has ended.", details: [], request_id: "req-expired" } } });

describe("accessibility (axe, WCAG 2.0/2.1 A and AA)", () => {
  it.each([
    ["sign-in", "/login", null],
    ["first administrator setup", "/setup", null],
    ["dashboard", "/", "viewer"],
    ["assets", "/assets", "viewer"],
    ["findings", "/findings", "viewer"],
    ["scan center with the launch form", "/scans", "operator"],
    ["dependencies", "/dependencies", "viewer"],
    ["schedules", "/schedules", "viewer"],
    ["reports", "/reports", "operator"],
    ["command center with a prepared command", "/commands?command=export-findings", "admin"],
    ["your sessions", "/account", "viewer"],
    ["user list", "/admin/users", "admin"],
    ["settings", "/admin/settings", "admin"],
  ])("%s has no violations", async (_name, path, who) => {
    const user = start(path);
    if (who) await signIn(user, who);
    await screen.findByRole("heading", { level: 1 });
    // Wait for the data, so the table and form controls are part of what axe sees.
    await waitFor(() => expect(screen.queryByText("Loading…")).not.toBeInTheDocument(), { timeout: 4000 });
    await expectAccessible();
  }, 15000);
});

describe("keyboard use", () => {
  it("reaches and submits the launch form in the Scan Center with the keyboard alone", async () => {
    const user = start("/scans");
    await signIn(user, "operator");
    await screen.findByRole("form", { name: "Launch a scan" });
    // The skip link comes first, then navigation, then the page.
    await user.tab();
    expect(document.activeElement).toHaveTextContent("Skip to content");
    await waitFor(() => expect(screen.getByRole("button", { name: "Request scan" })).toBeEnabled());
    await tabTo(user, isButton("Request scan"));
    await user.keyboard("{Enter}");
    // The first invalid control receives focus, so the problem is announced where the person is.
    await waitFor(() => expect(document.activeElement).toHaveAttribute("aria-invalid", "true"));
    expect(document.activeElement).toHaveAccessibleDescription("Choose an asset");
  });

  it("opens a user from the user list with the keyboard alone", async () => {
    const user = start("/admin/users");
    await signIn(user, "admin");
    await screen.findByRole("region", { name: /users/i });
    const link = await tabTo(user, (el) => el.tagName === "A" && el.getAttribute("href")?.startsWith("/admin/users/") === true);
    expect(link).toBeTruthy();
    await user.keyboard("{Enter}");
    await waitFor(() => expect(screen.queryByRole("heading", { level: 1, name: "Administration" })).not.toBeInTheDocument());
    expect(await screen.findByRole("heading", { level: 1 })).toBeInTheDocument();
  });

  it("moves focus to the page after navigating", async () => {
    const user = start("/assets");
    await signIn(user, "viewer");
    await screen.findByRole("heading", { name: "Assets" });
    await user.click(screen.getByRole("link", { name: "Findings" }));
    await screen.findByRole("heading", { name: "Findings" });
    await waitFor(() => expect(document.activeElement).toBe(document.getElementById("main")));
  });

  it("names each page in the browser title", async () => {
    const user = start("/assets");
    await signIn(user, "viewer");
    await screen.findByRole("heading", { name: "Assets" });
    await waitFor(() => expect(document.title).toBe("Assets - ASPM Console"));
  });
});

describe("focus after a confirmation", () => {
  function Harness({ onConfirm = () => {} }: { onConfirm?: () => void }) {
    return <ConfirmButton label="End session" question="End it?" onConfirm={onConfirm} />;
  }

  it("moves focus to the safe choice, and back to the button when it is kept", async () => {
    const user = userEvent.setup();
    render(<Harness />);
    await user.click(screen.getByRole("button", { name: "End session" }));
    expect(screen.getByRole("button", { name: "Keep" })).toHaveFocus();
    await user.keyboard("{Enter}");
    expect(screen.getByRole("button", { name: "End session" })).toHaveFocus();
  });

  it("returns focus on Escape and after confirming", async () => {
    const user = userEvent.setup();
    const confirm = vi.fn();
    render(<Harness onConfirm={confirm} />);
    await user.click(screen.getByRole("button", { name: "End session" }));
    await user.keyboard("{Escape}");
    expect(screen.getByRole("button", { name: "End session" })).toHaveFocus();
    await user.click(screen.getByRole("button", { name: "End session" }));
    await user.click(screen.getByRole("button", { name: "Yes, end session" }));
    expect(confirm).toHaveBeenCalledOnce();
    expect(screen.getByRole("button", { name: "End session" })).toHaveFocus();
  });
});

describe("no information by colour alone", () => {
  it.each(["critical", "high", "medium", "low", "info", "unassigned"] as const)("the %s severity badge carries its text", (value) => {
    render(<SeverityBadge value={value} />);
    expect(screen.getByText(value)).toBeInTheDocument();
  });

  it("states a missing severity as text", () => {
    render(<SeverityBadge value={null} />);
    expect(screen.getByText("—")).toBeInTheDocument();
  });

  it("turns animation off when the person asks for reduced motion", () => {
    const css = readFileSync("src/index.css", "utf8");
    expect(css).toMatch(/@media \(prefers-reduced-motion: reduce\)[\s\S]*animation-duration:\s*0\.01ms/);
    expect(css).toMatch(/transition-duration:\s*0\.01ms/);
  });
});

describe("failure handling", () => {
  it("shows a recoverable message when a page fails to draw, and recovers on navigation", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    function Broken(): ReactElement { throw new Error("boom"); }
    function Host() {
      const [page, setPage] = useState("broken");
      return (
        <>
          <button onClick={() => setPage("ok")}>Go</button>
          <ErrorBoundary resetKey={page}>{page === "broken" ? <Broken /> : <p>Fine page</p>}</ErrorBoundary>
        </>
      );
    }
    const user = userEvent.setup();
    render(<Host />);
    expect(screen.getByRole("alert")).toHaveTextContent("Something went wrong");
    expect(screen.queryByText(/boom/)).not.toBeInTheDocument(); // the cause is not shown to the user
    await user.click(screen.getByRole("button", { name: "Go" }));
    expect(screen.getByText("Fine page")).toBeInTheDocument();
  });

  it("shows an offline banner while the browser is offline", async () => {
    render(<OfflineBanner />);
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    act(() => { window.dispatchEvent(new Event("offline")); });
    expect(screen.getByRole("alert")).toHaveTextContent("You are offline");
    act(() => { window.dispatchEvent(new Event("online")); });
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("returns to sign-in when any call answers 401, and back to the same page afterwards", async () => {
    let expired = false;
    const api = mockClient(undefined, (request: MockRequest) =>
      expired && request.method === "GET" && request.path.startsWith("/findings") ? unauthenticated() : undefined);
    const user = start("/assets", api);
    await signIn(user, "viewer");
    await screen.findByRole("heading", { name: "Assets" });
    expired = true;
    await user.click(screen.getByRole("link", { name: "Findings" }));
    expect(await screen.findByLabelText("Username")).toBeInTheDocument();
    expired = false;
    await signIn(user, "viewer");
    expect(await screen.findByRole("heading", { name: "Findings" })).toBeInTheDocument();
  });

  it("shows an unavailable source as a banner, never as an empty list", async () => {
    const api = mockClient(undefined, (request: MockRequest) => request.method === "GET" && request.path === "/findings"
      ? { status: 200, body: { data: [], meta: { request_id: "r-1", page: 1, page_size: 25, total: 0, partial: true, sources: { defectdojo: { status: "unavailable", error: "timeout" } } } } }
      : undefined);
    const user = start("/findings", api);
    await signIn(user, "viewer");
    expect(await screen.findByText(/DefectDojo is unavailable/)).toBeInTheDocument();
    expect(screen.getByText(/not an empty result/)).toBeInTheDocument();
    expect(screen.queryByText("No findings match.")).not.toBeInTheDocument();
  });

  it("still says 'no match' for a genuinely empty list", async () => {
    const api = mockClient(undefined, (request: MockRequest) => request.method === "GET" && request.path === "/findings"
      ? { status: 200, body: { data: [], meta: { request_id: "r-2", page: 1, page_size: 25, total: 0 } } }
      : undefined);
    const user = start("/findings", api);
    await signIn(user, "viewer");
    expect(await screen.findByText("No findings match.")).toBeInTheDocument();
  });

  it("shows a 502 as an error banner naming the source", async () => {
    const user = start("/assets");
    await signIn(user, "upstream");
    const alerts = await screen.findAllByRole("alert");
    expect(alerts.map((a) => a.textContent).join(" ")).toMatch(/unavailable/i);
    expect(screen.queryByText("No assets match.")).not.toBeInTheDocument();
  });
});

describe("commands the server cannot run", () => {
  it("disables the run button at once, with the listed reason as text and tooltip", async () => {
    const user = start("/commands?command=enrich.run");
    await signIn(user, "admin");
    const run = await screen.findByRole("button", { name: "Run command" });
    expect(run).toBeDisabled();
    expect(run).toHaveAttribute("title", expect.stringContaining("write credential is not configured"));
    expect(run).toHaveAccessibleDescription(/write credential is not configured/);
    expect(screen.getAllByText(/Not available:/).length).toBeGreaterThan(0);
  });

  it("still handles a 501 answer for a command the list showed as available", async () => {
    const user = start("/commands?command=feeds.refresh");
    await signIn(user, "admin");
    const run = await screen.findByRole("button", { name: "Run command" });
    expect(run).toBeEnabled();
    await user.click(run);
    expect(await screen.findByText(/Not available: This command is not available/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Run command" })).toBeDisabled();
  });
});

describe("first administrator setup", () => {
  it("shows the token field unless the flag is exactly 'false'", () => {
    expect(flagOn(undefined)).toBe(true);
    expect(flagOn("true")).toBe(true);
    expect(flagOn("")).toBe(true);
    expect(flagOn("false")).toBe(false);
  });

  it("requires a token only when the field is shown", () => {
    const form = { username: "a", password: "p", repeat: "p" };
    expect(setupSchema(true).safeParse({ ...form, setup_token: "  " }).success).toBe(false);
    expect(setupSchema(true).safeParse({ ...form, setup_token: "t" }).success).toBe(true);
    expect(setupSchema(false).safeParse({ ...form, setup_token: "" }).success).toBe(true);
  });
});

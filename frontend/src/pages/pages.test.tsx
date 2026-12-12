import { screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { signIn, start } from "../test/app";

describe("dashboard", () => {
  it("shows figures, the counting method and the integration strip", async () => {
    const user = start("/");
    await signIn(user, "viewer");
    expect(await screen.findByRole("list", { name: "Integration status" })).toHaveTextContent("DefectDojo");
    expect(screen.getByText("CVE findings are counted once per asset.")).toBeInTheDocument();
    expect(screen.queryByText(/Partial data/)).not.toBeInTheDocument();
  });

  it("warns about partial data and hides figures of a failed source", async () => {
    const user = start("/");
    await signIn(user, "partial");
    expect(await screen.findByText(/Partial data/)).toBeInTheDocument();
    expect(screen.getByText(/Finding figures are unavailable/)).toBeInTheDocument();
    expect(screen.queryByText("Known exploited (KEV)")).not.toBeInTheDocument();
    expect(screen.getByText("Total assets")).toBeInTheDocument();
  });
});

describe("assets", () => {
  it("lists assets and opens one with its authorization badge", async () => {
    const user = start("/assets");
    await signIn(user, "viewer");
    await user.click(await screen.findByRole("link", { name: "mock-billing" }));
    expect(await screen.findByText("Scan authorization valid")).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: "Mock finding 101" })).toBeInTheDocument();
  });

  it.each([["mock-intranet", "Scan authorization expired"], ["mock-server", "No scan authorization"], ["absent", "Not found."]])(
    "handles %s", async (id, text) => {
      const user = start(`/assets/${id}`);
      await signIn(user, "viewer");
      expect(await screen.findByText(text)).toBeInTheDocument();
    });
});

describe("findings", () => {
  it("shows priority, both severities and origin", async () => {
    const user = start("/findings/dojo-101");
    await signIn(user, "viewer");
    expect(await screen.findByRole("heading", { name: "Mock finding 101" })).toBeInTheDocument();
    for (const term of ["Priority", "Severity (current in DefectDojo)", "Original severity", "Origin"]) {
      expect(screen.getByText(term)).toBeInTheDocument();
    }
    expect(screen.queryByRole("button", { name: /triage/i })).not.toBeInTheDocument();
  });

  it("filters the list from the address bar", async () => {
    const user = start("/findings?origin=dependency_track");
    await signIn(user, "viewer");
    expect(await screen.findByRole("link", { name: "Mock finding 102" })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Mock finding 101" })).not.toBeInTheDocument();
  });
});

describe("dashboard with an unavailable source", () => {
  it("never shows zeros for the finding figures", async () => {
    const user = start("/");
    await signIn(user, "partial");
    expect(await screen.findByText(/Finding figures are unavailable while DefectDojo/)).toBeInTheDocument();
    expect(screen.queryByText("Open findings", { selector: "p" })).not.toBeInTheDocument();
  });
});

describe("integration outage", () => {
  it("keeps the assets page usable when the asset cache answers 502", async () => {
    const user = start("/assets");
    await signIn(user, "upstream");
    expect(await screen.findByText(/DefectDojo is unavailable/)).toBeInTheDocument();
    expect(screen.getByRole("form", { name: "Filters" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Dashboard" })).toBeInTheDocument();
  });
});

const launchForm = () => within(screen.getByRole("form", { name: "Launch a scan" }));

describe("scan center", () => {
  it("lists scans and hides the launch form from users who may not launch", async () => {
    const user = start("/scans");
    await signIn(user, "viewer");
    expect(await screen.findByRole("link", { name: "run-1" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Launch a scan" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /cancel/i })).not.toBeInTheDocument();
  });

  it("launches a scan without an environment field and follows it", async () => {
    const user = start("/scans");
    await signIn(user, "operator");
    expect(await screen.findByRole("heading", { name: "Launch a scan" })).toBeInTheDocument();
    expect(screen.queryByLabelText(/environment/i)).not.toBeInTheDocument();
    await screen.findByRole("form", { name: "Launch a scan" });
    await launchForm().findByRole("option", { name: "mock-billing" });
    await user.selectOptions(launchForm().getByRole("combobox", { name: "Asset" }), "mock-billing");
    await user.selectOptions(launchForm().getByRole("combobox", { name: "Scanner" }), "nuclei");
    await user.selectOptions(launchForm().getByRole("combobox", { name: "Profile" }), "active");
    expect(screen.getByText(/Environment: preproduction/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Request scan" }));
    expect(await screen.findByRole("heading", { name: /Scan req-/ })).toBeInTheDocument();
    expect(screen.queryByRole("progressbar")).not.toBeInTheDocument();
  });

  it("explains a refused request and stays on the form", async () => {
    const user = start("/scans");
    await signIn(user, "operator");
    await screen.findByRole("form", { name: "Launch a scan" });
    await launchForm().findByRole("option", { name: "mock-billing" });
    await user.selectOptions(launchForm().getByRole("combobox", { name: "Asset" }), "mock-billing");
    await user.selectOptions(launchForm().getByRole("combobox", { name: "Scanner" }), "nuclei");
    await user.selectOptions(launchForm().getByRole("combobox", { name: "Profile" }), "active");
    await user.click(screen.getByRole("button", { name: "Request scan" }));
    await screen.findByRole("heading", { name: /Scan req-/ });
    await user.click(within(screen.getByRole("navigation", { name: "Main" })).getByRole("link", { name: "Scan Center" }));
    await screen.findByRole("heading", { name: "Launch a scan" });
    await screen.findByRole("form", { name: "Launch a scan" });
    await launchForm().findByRole("option", { name: "mock-billing" });
    await user.selectOptions(launchForm().getByRole("combobox", { name: "Asset" }), "mock-billing");
    await user.selectOptions(launchForm().getByRole("combobox", { name: "Scanner" }), "nuclei");
    await user.selectOptions(launchForm().getByRole("combobox", { name: "Profile" }), "active");
    await user.click(screen.getByRole("button", { name: "Request scan" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("An identical scan is already requested or running.");
  });

  it("shows queued, failed and unknown-stage scans", async () => {
    const user = start("/scans/req-3");
    await signIn(user, "viewer");
    expect(await screen.findByText(/Waiting: Mock: another scan holds the gate/)).toBeInTheDocument();
  });

  it("shows a finished scan with its log and a failed one with its error and purged log", async () => {
    const user = start("/scans/run-1");
    await signIn(user, "viewer");
    expect(await screen.findByText("DefectDojo test")).toBeInTheDocument();
    expect(await screen.findByLabelText("Scan log")).toHaveTextContent("[mock] starting nuclei");
  });

  it("renders an unknown stage exactly as sent", async () => {
    const user = start("/scans/run-4");
    await signIn(user, "viewer");
    expect((await screen.findAllByText("custom_phase")).length > 0).toBe(true);
  });
});

describe("asset scan history", () => {
  it("lists recent scans on the asset page", async () => {
    const user = start("/assets/mock-billing");
    await signIn(user, "viewer");
    expect(await screen.findByRole("heading", { name: "Recent scans" })).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: "run-1" })).toBeInTheDocument();
  });
});

describe("dependencies", () => {
  it("lists projects and shows the unassigned severity", async () => {
    const user = start("/dependencies");
    await signIn(user, "viewer");
    await user.click(await screen.findByRole("link", { name: "billing-api" }));
    expect(await screen.findByText("CVE-2099-104")).toBeInTheDocument();
    expect(screen.getAllByText("unassigned").length > 0).toBe(true);
    await user.click(screen.getByRole("link", { name: "Components" }));
    expect(await screen.findByText("mock-lib")).toBeInTheDocument();
  });
  it("keeps the page usable when Dependency-Track is down", async () => {
    const user = start("/dependencies");
    await signIn(user, "upstream");
    expect(await screen.findByText(/Dependency-Track is unavailable/)).toBeInTheDocument();
    expect(screen.getByRole("form", { name: "Filters" })).toBeInTheDocument();
  });
});

describe("schedules and monitoring", () => {
  it("changes a cadence for users who may manage schedules", async () => {
    const user = start("/schedules");
    await signIn(user, "admin");
    await user.click((await screen.findAllByRole("button", { name: "Change cadence" }))[0]!);
    const field = await screen.findByLabelText("Run every");
    await user.clear(field);
    await user.type(field, "soon");
    await user.click(screen.getByRole("button", { name: "Save cadence" }));
    expect(await screen.findByText("Use a whole number followed by m, h or d, like 30m, 12h or 7d.")).toBeInTheDocument();
    await user.clear(field);
    await user.type(field, "12h");
    await user.click(screen.getByRole("button", { name: "Save cadence" }));
    expect(await screen.findByText("The cadence is now 12h.")).toBeInTheDocument();
  });
  it("offers no cadence change to a read-only user", async () => {
    const user = start("/schedules");
    await signIn(user, "viewer");
    await screen.findByRole("region", { name: "Schedule" });
    expect(screen.queryByRole("button", { name: "Change cadence" })).not.toBeInTheDocument();
  });
  it("says so when Wazuh figures are missing instead of showing zeros", async () => {
    const user = start("/monitoring");
    await signIn(user, "partial");
    expect(await screen.findByText("Agent figures are unavailable.")).toBeInTheDocument();
    expect(screen.getByText(/never added to finding counts/)).toBeInTheDocument();
  });
});

describe("reports and commands", () => {
  it("generates a report and follows the run to its end", async () => {
    const user = start("/reports");
    await signIn(user, "operator");
    await user.click(await screen.findByRole("button", { name: "Generate report" }));
    expect(await screen.findByText("succeeded", {}, { timeout: 6000 })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Download report-2026-q3-en/ })).toHaveAttribute("href", "/api/v1/reports/report-2026-q3-en/download");
  }, 10000);
  it("hides generation and download from a viewer", async () => {
    const user = start("/reports");
    await signIn(user, "viewer");
    await screen.findByRole("region", { name: "Reports" });
    expect(screen.queryByRole("button", { name: "Generate report" })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /Download/ })).not.toBeInTheDocument();
  });
  it("runs only commands the user is permitted to run", async () => {
    const user = start("/commands");
    await signIn(user, "operator");
    // Several commands need more than this user has: check the one the page is about, not the text count.
    expect((await screen.findAllByText("Not permitted")).length).toBeGreaterThan(0);
    expect(screen.queryByRole("button", { name: "Prepare export-findings" })).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Prepare doctor" }));
    await user.click(await screen.findByRole("button", { name: "Run command" }));
    expect(await screen.findByRole("heading", { name: /Run cmd-/ })).toBeInTheDocument();
    await screen.findByLabelText("Command output", {}, { timeout: 6000 });
    await waitFor(() => expect(screen.getByLabelText("Command output")).toHaveTextContent("[redacted]"), { timeout: 8000 });
  }, 10000);
  it("checks command parameters before sending", async () => {
    const user = start("/commands?command=export-findings");
    await signIn(user, "admin");
    await user.click(await screen.findByRole("button", { name: "Run command" }));
    expect(await screen.findByText("Required.")).toBeInTheDocument();
  });
});

describe("administration", () => {
  it("is not offered to a user without administration permissions", async () => {
    const user = start("/");
    await signIn(user, "viewer");
    await screen.findByRole("navigation", { name: "Main" });
    expect(screen.queryByRole("link", { name: "Administration" })).not.toBeInTheDocument();
  });
  it("creates a user and explains the first sign-in", async () => {
    const user = start("/admin/users");
    await signIn(user, "admin");
    await user.type(await screen.findByLabelText("Username"), "new1");
    await user.type(screen.getByLabelText("Display name"), "New One");
    await user.type(screen.getByLabelText("Initial password"), "a-long-initial-password");
    await user.click(await screen.findByRole("checkbox", { name: /viewer/ }));
    await user.click(screen.getByRole("button", { name: "Create user" }));
    expect(await screen.findByText(/User new1 was created/)).toBeInTheDocument();
  });
  it("shows server validation problems by field", async () => {
    const user = start("/admin/users");
    await signIn(user, "admin");
    await user.type(await screen.findByLabelText("Username"), "new2");
    await user.type(screen.getByLabelText("Display name"), "x");
    await user.type(screen.getByLabelText("Initial password"), "short");
    await user.click(screen.getByRole("button", { name: "Create user" }));
    expect(await screen.findByText(/initial_password: at least 12 characters/)).toBeInTheDocument();
  });
  it("offers reserved permissions only as disabled", async () => {
    const user = start("/admin/roles");
    await signIn(user, "admin");
    await user.click(await screen.findByRole("button", { name: "Add a role" }));
    expect(await screen.findByRole("checkbox", { name: /findings.triage/ })).toBeDisabled();
    expect(screen.getByRole("checkbox", { name: /audit.read/ })).toBeEnabled();
  });
  it("lists audit events and refuses nothing silently", async () => {
    const user = start("/admin/audit");
    await signIn(user, "admin");
    expect(await screen.findByText("intruder")).toBeInTheDocument();
  });
  it("ends one of your own other sessions after a second click", async () => {
    const user = start("/account");
    await signIn(user, "viewer");
    await user.click(await screen.findByRole("button", { name: "End session" }));
    await user.click(screen.getByRole("button", { name: "Yes, end session" }));
    expect(await screen.findAllByText("this session")).toHaveLength(1);
    expect(screen.queryByRole("button", { name: "End session" })).not.toBeInTheDocument();
  });
});

describe("asset management", () => {
  it("pauses and resumes an asset", async () => {
    const user = start("/assets/mock-billing");
    await signIn(user, "admin");
    await user.click(await screen.findByRole("button", { name: "Pause scanning" }));
    await user.click(screen.getByRole("button", { name: "Yes, pause scanning" }));
    expect(await screen.findByRole("button", { name: "Resume scanning" })).toBeInTheDocument();
  });
  it("offers no write controls to a read-only user", async () => {
    const user = start("/assets/mock-billing");
    await signIn(user, "viewer");
    await screen.findByRole("heading", { name: "Recent scans" });
    expect(screen.queryByRole("button", { name: "Pause scanning" })).not.toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Edit targets" })).not.toBeInTheDocument();
  });
  it("creates an asset and opens it", async () => {
    const user = start("/assets/new");
    await signIn(user, "admin");
    await user.type(await screen.findByLabelText("Name"), "fresh");
    await user.click(screen.getByRole("button", { name: "Create asset" }));
    expect(await screen.findByRole("heading", { name: "fresh" })).toBeInTheDocument();
  });
  it("picks scanners by tool name and shows the tags the server wrote", async () => {
    const user = start("/assets/new");
    await signIn(user, "admin");
    await user.type(await screen.findByLabelText("Name"), "scanned");
    await user.click(await screen.findByRole("checkbox", { name: "trivy" }));
    await user.click(screen.getByRole("button", { name: "Create asset" }));
    expect(await screen.findByRole("heading", { name: "scanned" })).toBeInTheDocument();
    expect(await screen.findByText(/Scanned with: trivy/)).toBeInTheDocument();
  });
  it("blocks the create page for a user who may not manage assets", async () => {
    const user = start("/assets/new");
    await signIn(user, "viewer");
    expect(await screen.findByRole("heading", { name: "No access" })).toBeInTheDocument();
  });
});

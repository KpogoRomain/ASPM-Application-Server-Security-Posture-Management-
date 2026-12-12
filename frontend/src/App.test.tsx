import { screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { MOCK_CODE } from "./mocks/mockApi";
import { signIn, start } from "./test/app";

describe("application", () => {
  it("protects routes and returns to the requested page", async () => {
    const user = start("/assets");
    await signIn(user, "viewer");
    expect(await screen.findByRole("heading", { name: "Assets" })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Administration" })).not.toBeInTheDocument();
  });

  it("blocks a page the account may not view", async () => {
    const user = start("/admin");
    await signIn(user, "viewer");
    expect(await screen.findByRole("heading", { name: "No access" })).toBeInTheDocument();
  });

  it("shows a message after a failed sign-in", async () => {
    const user = start();
    await signIn(user, "nobody");
    expect(await screen.findByRole("alert")).toHaveTextContent("Sign-in failed");
  });

  it("completes the MFA challenge", async () => {
    const user = start();
    await signIn(user, "mfa");
    await user.type(await screen.findByLabelText("6-digit code"), MOCK_CODE);
    await user.click(screen.getByRole("button", { name: "Verify" }));
    expect(await screen.findByRole("heading", { name: "Dashboard" })).toBeInTheDocument();
  });

  it("enrolls MFA and requires acknowledging the recovery codes", async () => {
    const user = start();
    await signIn(user, "enroll");
    await user.click(await screen.findByRole("button", { name: "Show QR code" }));
    expect(await screen.findByText("MOCKMOCKMOCKMOCK")).toBeInTheDocument();
    expect(screen.getByRole("img", { name: /QR code/ })).toBeInTheDocument();
    await user.type(screen.getByLabelText("6-digit code"), MOCK_CODE);
    await user.click(screen.getByRole("button", { name: "Confirm" }));
    const next = await screen.findByRole("button", { name: "Continue" });
    expect(next).toBeDisabled();
    await user.click(screen.getByRole("checkbox"));
    await user.click(next);
    expect(await screen.findByRole("heading", { name: "Dashboard" })).toBeInTheDocument();
  });

  it("forces a password change", async () => {
    const user = start();
    await signIn(user, "expired");
    await user.type(await screen.findByLabelText("Current password"), "a");
    await user.type(screen.getByLabelText("New password"), "b");
    await user.type(screen.getByLabelText("Repeat new password"), "b");
    await user.click(screen.getByRole("button", { name: "Change password" }));
    expect(await screen.findByRole("heading", { name: "Dashboard" })).toBeInTheDocument();
  });

  it("creates the first administrator", async () => {
    const user = start("/setup");
    await user.type(await screen.findByLabelText("Setup token"), "any-token");
    await user.type(screen.getByLabelText("Username"), "root");
    await user.type(screen.getByLabelText("Password"), "p");
    await user.type(screen.getByLabelText("Repeat password"), "p");
    await user.click(screen.getByRole("button", { name: "Create administrator" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Administrator created");
  });

  it("asks for the setup token before sending anything", async () => {
    const user = start("/setup");
    await user.type(await screen.findByLabelText("Username"), "root");
    await user.type(screen.getByLabelText("Password"), "p");
    await user.type(screen.getByLabelText("Repeat password"), "p");
    await user.click(screen.getByRole("button", { name: "Create administrator" }));
    expect(await screen.findByText("Required")).toBeInTheDocument();
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
  });
});

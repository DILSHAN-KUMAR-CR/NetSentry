// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { beforeEach, afterEach, describe, it, expect, vi } from "vitest";
import { Login } from "./Login";
import { api } from "./api";

vi.mock("./api", async (load) => ({
  ...(await load<typeof import("./api")>()),
  api: vi.fn(),
}));
const request = vi.mocked(api);
let root: Root;
let host: HTMLElement;
const done = vi.fn();
function button(label: string) {
  return [...host.querySelectorAll("button")].find(
    (b) => b.textContent === label,
  )!;
}
function input(name: string) {
  return host.querySelector<HTMLInputElement>('input[name="' + name + '"]')!;
}
async function click(label: string) {
  await act(async () => {
    button(label).click();
  });
}
async function fillRegistration(confirm = "example-registration") {
  await click("Create account");
  input("username").value = "student.1";
  input("password").value = "example-registration";
  input("confirm").value = confirm;
}
beforeEach(async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  request.mockReset();
  done.mockClear();
  host = document.createElement("div");
  document.body.append(host);
  root = createRoot(host);
  await act(async () => root.render(<Login done={done} />));
});
afterEach(async () => {
  await act(async () => root.unmount());
  host.remove();
  vi.unstubAllGlobals();
});
describe("workspace authentication", () => {
  it("renders sign-in and submits credentials through the existing client", async () => {
    expect(host.querySelector("h1")?.textContent).toBe("Workspace sign in");
    input("username").value = "student";
    input("password").value = "example-registration";
    const user = { id: 7, username: "student", role: "analyst" };
    request.mockResolvedValue(user);
    await click("Sign in");
    expect(done).toHaveBeenCalledWith(user);
  });
  it("switches modes and discards passwords on return", async () => {
    await fillRegistration();
    expect(input("password").minLength).toBe(12);
    await click("Back to sign in");
    expect(input("confirm")).toBeNull();
    expect(input("password").value).toBe("");
  });
  it("reports confirmation mismatch before contacting the API", async () => {
    await fillRegistration("different");
    await click("Register");
    expect(host.querySelector('[role="alert"]')?.textContent).toContain(
      "Passwords do not match",
    );
    expect(request).not.toHaveBeenCalled();
  });
  it("returns to sign-in after success without opening a session", async () => {
    await fillRegistration();
    request.mockResolvedValue({});
    await click("Register");
    expect(request).toHaveBeenCalledWith("/register", "POST", {
      username: "student.1",
      password: "example-registration",
    });
    expect(host.querySelector('[role="status"]')?.textContent).toContain(
      "Account created",
    );
    expect(button("Sign in")).toBeTruthy();
    expect(input("username").value).toBe("student.1");
    expect(input("password").value).toBe("");
    expect(done).not.toHaveBeenCalled();
  });
  it("keeps the registration form and shows a duplicate response", async () => {
    await fillRegistration();
    request.mockRejectedValue(new Error("Username already exists."));
    await click("Register");
    expect(host.querySelector('[role="alert"]')?.textContent).toContain(
      "Username already exists.",
    );
    expect(input("confirm")).toBeTruthy();
  });
  it("disables actions while waiting for registration", async () => {
    let finish!: () => void;
    request.mockReturnValue(
      new Promise<void>((resolve) => {
        finish = resolve;
      }),
    );
    await fillRegistration();
    await click("Register");
    expect(button("Working…").disabled).toBe(true);
    expect(button("Back to sign in").disabled).toBe(true);
    await act(async () => finish());
  });
});

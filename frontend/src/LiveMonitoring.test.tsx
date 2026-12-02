// @vitest-environment jsdom
import { it, expect, vi, afterEach } from "vitest";
import { act } from "react";
import { createRoot } from "react-dom/client";
import { LiveMonitoring, socketUrl } from "./LiveMonitoring";
afterEach(() => vi.unstubAllGlobals());
it("builds a same-origin socket scoped to the selected workspace without a credential in its URL", () => {
  history.replaceState({}, "", "/?workspace_id=9#monitoring");
  const url = new URL(socketUrl(13));
  expect(url.host).toBe(location.host);
  expect(url.protocol).toBe(location.protocol === "https:" ? "wss:" : "ws:");
  expect(url.pathname).toBe("/api/live/stream/13");
  expect(Array.from(url.searchParams.keys())).toEqual(["workspace_id"]);
});
it("shows the unenrolled state and never starts a capture on page entry", async () => {
  const fetcher = vi.fn(async () => ({ ok: true, json: async () => [] }));
  vi.stubGlobal("fetch", fetcher);
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const host = document.createElement("div"),
    root = createRoot(host);
  await act(async () => root.render(<LiveMonitoring />));
  expect(host.textContent).toContain("No sensors enrolled");
  expect(host.textContent).toContain("No capture sessions");
  expect(fetcher.mock.calls.length).toBe(2);
  await act(async () => root.unmount());
});

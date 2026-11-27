import { afterEach, describe, expect, it, vi } from "vitest";
import { api, num, ruleName, utc } from "./api";
describe("analyst presentation", () => {
  it("uses UTC without locale drift", () =>
    expect(utc(0)).toBe("1970-01-01 00:00:00 UTC"));
  it("formats counts and exposes unknown rule names", () => {
    expect(num(1234)).toBe("1,234");
    expect(ruleName("future")).toBe("future");
  });
});
describe("same-origin transport", () => {
  afterEach(() => vi.unstubAllGlobals());
  it("submits a JSON mutation with its request guard", async () => {
    const send = vi.fn().mockResolvedValue(new Response('{"ok":true}'));
    vi.stubGlobal("fetch", send);
    await api("/anything", "POST", { x: 1 });
    expect(send.mock.calls[0][1]).toMatchObject({
      credentials: "same-origin",
      headers: {
        "X-NetSentry-Request": "1",
        "Content-Type": "application/json",
      },
      body: '{"x":1}',
    });
  });
  it("surfaces the API error", async () => {
    vi.stubGlobal(
      "fetch",
      vi
        .fn()
        .mockResolvedValue(
          new Response('{"detail":"Queue full"}', { status: 429 }),
        ),
    );
    await expect(api("/captures")).rejects.toThrow("Queue full");
  });
});

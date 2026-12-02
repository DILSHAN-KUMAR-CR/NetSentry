// @vitest-environment jsdom
import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { WorkspaceGate, workspaceUrl } from "./Workspaces";
import { apiUrl } from "./api";

const spaces = [
  { id: 2, name: "A", role: "analyst" },
  { id: 3, name: "B", role: "administrator" },
];
beforeEach(() => vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true));
afterEach(() => vi.unstubAllGlobals());
async function render(id: number, rows = spaces) {
  history.replaceState(null, "", "/?workspace_id=" + id + "#alert/14");
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => new Response(JSON.stringify(rows))),
  );
  const node = document.createElement("div"),
    root = createRoot(node);
  await act(async () =>
    root.render(
      <WorkspaceGate logout={async () => {}}>
        {(space, choose) => (
          <button onClick={choose}>
            {space.name}/{space.role}
          </button>
        )}
      </WorkspaceGate>,
    ),
  );
  return { node, root };
}
it("selects the authorized membership role and switches to a clean home", async () => {
  const { node, root } = await render(2);
  expect(node.textContent).toBe("A/analyst");
  await act(async () => node.querySelector("button")!.click());
  expect(
    [
      ...node.querySelectorAll<HTMLAnchorElement>(
        "a.button[href*=workspace_id]",
      ),
    ].map((a) => a.href),
  ).toEqual([workspaceUrl(2), workspaceUrl(3)]);
  expect(workspaceUrl(3)).toContain("?workspace_id=3#home");
  expect(apiUrl("/reports/14.pdf")).toBe("/api/reports/14.pdf?workspace_id=2");
  expect(apiUrl("/flows?offset=50")).toBe(
    "/api/flows?offset=50&workspace_id=2",
  );
  await act(async () => root.unmount());
});
it("hides the console for an unauthorized deep link and only offers actual memberships", async () => {
  const { node, root } = await render(99, [spaces[0]]);
  expect(node.querySelector("h1")?.textContent).toBe("Workspaces");
  expect(
    [
      ...node.querySelectorAll<HTMLAnchorElement>(
        "a.button[href*=workspace_id]",
      ),
    ].map((a) => a.textContent),
  ).toEqual(["A"]);
  await act(async () => root.unmount());
});

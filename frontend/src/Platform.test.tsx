// @vitest-environment jsdom
import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, expect, it, vi } from "vitest";
import { Permissions } from "./Permissions";
import { AssetInventory } from "./Operations";
import { Knowledge } from "./Knowledge";

afterEach(() => vi.unstubAllGlobals());
async function render(permissions: string[], page: "assets" | "docs") {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal(
    "fetch",
    vi.fn(
      async (url: string) =>
        new Response(
          JSON.stringify(
            url.includes("/workspace/permissions")
              ? { permissions }
              : url.includes("/knowledge/documents")
                ? [
                    {
                      id: 1,
                      name: "procedure.md",
                      owner_id: 3,
                      classification: "restricted",
                      collection: "Ops",
                      version: 3,
                      allowed_roles: ["analyst"],
                      allowed_users: [2],
                    },
                  ]
                : [],
          ),
        ),
    ),
  );
  const node = document.createElement("div"),
    root = createRoot(node);
  await act(async () =>
    root.render(
      <Permissions>
        {page === "docs" ? <Knowledge userId={3} /> : <AssetInventory />}
      </Permissions>,
    ),
  );
  return { node, root };
}
it("shows a viewer the inventory without registration controls", async () => {
  const { node, root } = await render(["workspace.read"], "assets");
  expect(node.textContent).toContain("No assets registered");
  expect(node.querySelector("form")).toBeNull();
  await act(async () => root.unmount());
});
it("preselects the owner’s current grants when editing a document", async () => {
  const { node, root } = await render(["documents.manage"], "docs");
  expect(
    node.querySelector<HTMLSelectElement>('select[name="roles"]')
      ?.selectedOptions[0].value,
  ).toBe("analyst");
  expect(
    node.querySelector<HTMLInputElement>('input[name="users"]')?.value,
  ).toBe("2");
  await act(async () => root.unmount());
});

import { expect, it } from "vitest";
import { place, type Graph, type Node } from "./Architecture";
import { switchPage } from "./WorkspaceMenu";
it("keeps list navigation and clears a previous workspace's object ID", () => {
  expect(switchPage("knowledge")).toBe("knowledge");
  expect(switchPage("incident/12")).toBe("home");
});
it("centers the most connected observed node without inventing neighbors", () => {
  const nodes = ["a", "c", "b"].map((id) => ({ id }) as Node);
  const graph: Graph = {
    nodes,
    limited: false,
    stats: {},
    links: ["a", "b"].map((to) => ({
      from: "c",
      to,
      kind: "observed",
      sources: ["PCAP"],
    })),
  };
  const result = place(graph);
  expect(result.c).toEqual({ x: 350, y: 215 });
  expect(Object.keys(result)).toHaveLength(3);
  expect(place({ ...graph, nodes: [], links: [] })).toEqual({});
});

/** The result card with the rows of 2 runs. */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { GRAPH, NODES, RESULT } from "../test/resultFixture";
import type { QueryCompare } from "../api/types";
import { exploreApi } from "../api/explore";
import { compareResult, rootStates, snapshotOfRow } from "./compareModel";
import { ResultCard, VIEW_KEY } from "./ResultCard";

const OLD_NODE = { id: "old-d3", labels: ["Device", "Obj"], properties: { uid: "dev:r3", hostname: "r3" } };
// The copy of r1 in the older run. No removed row touches it.
const OLD_R1 = { id: "old-d1", labels: ["Device", "Obj"], properties: { uid: "dev:r1", hostname: "r1" } };

const COMPARE: QueryCompare = {
  columns: RESULT.columns,
  key: ["device", "interface"],
  rows: [
    { ...RESULT.data[0], state: "changed", old_row: ["r1", "ge-0/0/1", "10.0.0.9"], changed_columns: ["address"] },
    { ...RESULT.data[1], state: "added" },
    { row: ["r3", "ge-0/0/3", "10.0.0.3"], nodes: ["old-d3"], state: "removed" },
  ],
  counts: { added: 1, removed: 1, changed: 1, same: 0 },
  partial: false,
  snapshot: 1000,
  against: 2000,
  graph: GRAPH,
  old_graph: { nodes: [OLD_R1, OLD_NODE], relationships: [], truncated: false },
};

let stored: Map<string, string>;
const storageBefore = Object.getOwnPropertyDescriptor(window, "localStorage");
beforeEach(() => {
  stored = new Map();
  Object.defineProperty(window, "localStorage", {
    configurable: true,
    value: {
      getItem: (k: string) => stored.get(k) ?? null,
      setItem: (k: string, v: string) => void stored.set(k, v),
      removeItem: (k: string) => void stored.delete(k),
      clear: () => stored.clear(),
    },
  });
});
afterEach(() => {
  if (storageBefore) Object.defineProperty(window, "localStorage", storageBefore);
  else delete (window as { localStorage?: Storage }).localStorage;
});

function renderCompare() {
  const { result, compare } = compareResult(COMPARE);
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <ResultCard result={result} compare={compare} onOpen={vi.fn()} />
    </QueryClientProvider>,
  );
}

describe("compareResult", () => {
  it("holds the nodes of both runs and the state of each row", () => {
    const { result, compare } = compareResult(COMPARE);
    expect(result.graph?.nodes.map((n) => n.id)).toEqual([...Object.values(NODES).map((n) => n.id), "old-d3"]);
    expect(compare.states).toEqual(["changed", "added", "removed"]);
    expect(compare.changed[0]).toEqual(new Set([2]));
    expect(compare.oldRows[0]).toEqual(["r1", "ge-0/0/1", "10.0.0.9"]);
    expect([0, 1, 2].map((i) => snapshotOfRow(compare, i))).toEqual(["2000", "2000", "1000"]);
    expect(rootStates(compare, [0, 1])).toEqual(["added", "changed"]);
    expect(compare.oldNodes).toEqual(new Set(["old-d3"]));
  });
});

describe("ResultCard with a comparison", () => {
  it("shows the state of each row and the old and new value of a changed cell", async () => {
    stored.set(VIEW_KEY, JSON.stringify("table"));
    const user = userEvent.setup();
    renderCompare();
    const table = screen.getByRole("grid", { name: "Result rows" });
    expect(within(table).getByRole("columnheader", { name: "State" })).toBeInTheDocument();
    const rows = within(table).getAllByRole("row").slice(1);
    expect(rows.map((r) => r.querySelectorAll("td")[0].textContent)).toEqual(["changed", "added", "removed"]);
    expect(rows[0].querySelector("del")?.textContent).toBe("10.0.0.9");
    expect(rows[0].querySelector("ins")?.textContent).toBe("10.0.0.1");

    await user.selectOptions(screen.getByLabelText("State"), "removed");
    const kept = within(table).getAllByRole("row").slice(1);
    expect(kept.map((r) => r.querySelectorAll("td")[1].textContent)).toEqual(["r3"]);
  });

  it("tags the root of each row in the tree with the row state", () => {
    stored.set(VIEW_KEY, JSON.stringify("tree"));
    renderCompare();
    const tree = screen.getByRole("tree", { name: "Result tree" });
    const roots = within(tree).getAllByRole("treeitem").filter((i) => i.getAttribute("aria-level") === "1");
    const tags = roots.map((r) => [...r.querySelectorAll(".rt-tag")].map((t) => t.textContent).join(" "));
    expect(tags).toEqual(["changed", "added", "removed"]);
  });

  it("reads the detail of a node of the older run in that run", async () => {
    stored.set(VIEW_KEY, JSON.stringify("tree"));
    const node = vi.spyOn(exploreApi, "node").mockResolvedValue({
      snapshot: 1,
      node: { id: "x", uid: "dev:r3", label: null, labels: [], name: "r3", properties: {}, bookkeeping: {} },
      neighbors: [],
    });
    const user = userEvent.setup();
    renderCompare();
    const tree = screen.getByRole("tree", { name: "Result tree" });
    const removed = within(tree).getAllByRole("treeitem").find((i) => i.textContent?.includes("removed"))!;
    await user.click(removed.querySelector(".rt-tog")!);
    expect(node).toHaveBeenCalledWith("dev:r3", "1000");
    expect(node).toHaveBeenCalledWith("dev:r1", undefined);
    node.mockRestore();
  });
});

import { describe, expect, it } from "vitest";
import { GRAPH, hub, NODES, RESULT } from "../test/resultFixture";
import {
  adjacency,
  branchText,
  buildRows,
  filterTree,
  findPath,
  groupText,
  itemText,
  keepFiltered,
  labelsOf,
  nearestRoots,
  propertiesOf,
  reveal,
  revealNode,
  rootsOf,
  summary,
  type DetailState,
  type PageState,
  type TreeInput,
} from "./treeModel";

const IFACE = "n:d1|g:HAS_INTERFACE:out:Interface";

function input(over: Partial<TreeInput> = {}, graph = GRAPH, rows = RESULT.data): TreeInput {
  const { roots, rowsOfRoot } = rootsOf(rows, graph);
  return {
    adj: adjacency(graph),
    roots,
    rowsOfRoot,
    resultRels: new Set(graph.relationships.map((r) => r.id)),
    detail: () => undefined,
    page: () => undefined,
    open: new Set(),
    limits: new Map(),
    full: false,
    ...over,
  };
}

const keys = (inp: TreeInput, extra?: Set<string>, pinned?: Set<string>) => buildRows(inp, extra, pinned).map((i) => i.key);

describe("roots", () => {
  it("takes the first node of each row, once, in row order", () => {
    const { roots, rowsOfRoot } = rootsOf(
      [...RESULT.data, { row: [], nodes: ["d1", "p1"] }],
      GRAPH,
    );
    expect(roots).toEqual(["d1", "d2"]);
    expect(rowsOfRoot.get("d1")).toEqual([0, 2]);
  });

  it("makes a row entry of a row whose nodes the view graph lacks, and lists the pending rows of a root", () => {
    const rows = [
      RESULT.data[0],
      { row: ["r9"], nodes: [], dropped: { nodes: ["x9"], relationships: [] } },
      { row: ["r1", "eth9"], nodes: ["d1"], dropped: { nodes: ["x8"], relationships: ["y8"] } },
    ];
    const r = rootsOf(rows, GRAPH);
    expect(r.top).toEqual([{ kind: "root", id: "d1" }, { kind: "row", index: 1 }]);
    expect(r.rowsOfRoot.get("d1")).toEqual([0, 2]);
    expect(r.pending.get("d1")).toEqual([2]);
    const loaded = rootsOf(rows, GRAPH, { present: new Set([...GRAPH.nodes.map((n) => n.id), "x9", "x8"]), rels: new Set(["y8"]) });
    expect(loaded.top).toEqual([{ kind: "root", id: "d1" }, { kind: "root", id: "x9" }]);
    expect(loaded.pending.size).toBe(0);
  });

  it("keeps the rows of the row filter only", () => {
    const r = rootsOf(RESULT.data, GRAPH, { keep: new Set([1]) });
    expect(r.roots).toEqual(["d2"]);
    expect(r.rowsOfRoot.get("d2")).toEqual([1]);
  });

  it("uses the payload nodes when no row has a row node index", () => {
    const { roots } = rootsOf([{ row: [1] }], GRAPH);
    expect(roots).toEqual(GRAPH.nodes.map((n) => n.id));
  });
});

describe("buildRows", () => {
  it("shows the roots, and the groups of an open node sorted by type", () => {
    const items = buildRows(input({ open: new Set(["n:d1"]) }));
    expect(items.map((i) => [i.key, i.kind, i.level, i.posinset, i.setsize])).toEqual([
      ["n:d1", "node", 1, 1, 2],
      [IFACE, "group", 2, 1, 2],
      ["n:d1|g:LOCATED_IN:out:Site", "group", 2, 2, 2],
      ["n:d2", "node", 1, 2, 2],
    ]);
    expect(items[0].rows).toEqual([0]);
  });

  it("shows a node already open above as a reference item", () => {
    const back = `${IFACE}|n:i1|g:HAS_INTERFACE:in:Device`;
    const items = buildRows(input({ open: new Set(["n:d1", IFACE, `${IFACE}|n:i1`, back]) }));
    const ref = items.find((i) => i.key === `${back}|n:d1`)!;
    expect(ref.kind).toBe("ref");
    expect(ref.reason).toBe("above");
    expect(ref.target).toBe("n:d1");
    expect(itemText(adjacency(GRAPH), ref)).toBe("r1  (already open above)");
  });

  it("shows another root as a reference item to its own branch", () => {
    const site = "n:d1|g:LOCATED_IN:out:Site|n:s1";
    const back = `${site}|g:LOCATED_IN:in:Device`;
    const items = buildRows(input({ open: new Set(["n:d1", "n:d1|g:LOCATED_IN:out:Site", site, back]) }));
    const refs = items.filter((i) => i.parent === back);
    expect(refs.map((r) => [r.nodeId, r.reason, r.target])).toEqual([
      ["d1", "above", "n:d1"],
      ["d2", "root", "n:d2"],
    ]);
  });

  it("joins the snapshot counts and adds the snapshot-only groups", () => {
    const detail = (uid: string): DetailState | undefined =>
      uid === "dev:r1"
        ? {
            status: "ok",
            groups: [
              { type: "HAS_INTERFACE", direction: "out", label: "Interface", count: 48 },
              { type: "HAS_VLAN", direction: "out", label: "Vlan", count: 3 },
              { type: "LOCATED_IN", direction: "out", label: "Site", count: 1 },
            ],
          }
        : undefined;
    const items = buildRows(input({ open: new Set(["n:d1", IFACE]), detail }));
    const groups = items.filter((i) => i.kind === "group").map((i) => groupText(i.group!));
    expect(groups).toEqual([
      "HAS_INTERFACE to Interface (1 in result, 48 in snapshot)",
      "HAS_VLAN to Vlan (0 in result, 3 in snapshot)",
      "LOCATED_IN to Site (1)",
    ]);
    const load = items.find((i) => i.key === `${IFACE}|load`)!;
    expect(load.kind).toBe("more");
    expect(itemText(adjacency(GRAPH), load)).toBe("Load 47 more from the snapshot");
  });

  it("shows the state of a snapshot page load", () => {
    const detail = (): DetailState => ({ status: "ok", groups: [{ type: "HAS_INTERFACE", direction: "out", label: "Interface", count: 120 }] });
    const at = (page: PageState) => buildRows(input({ open: new Set(["n:d1", IFACE]), detail, page: () => page })).filter((i) => i.parent === IFACE);
    expect(at({ offset: 50, status: "idle" }).at(-1)!.count).toBe(50);
    expect(at({ offset: 100, status: "idle" }).at(-1)!.count).toBe(20);
    expect(at({ offset: 50, status: "loading" }).at(-1)!.kind).toBe("loading");
    const err = at({ offset: 50, status: "error", message: "boom" }).at(-1)!;
    expect([err.kind, err.message, err.retry]).toEqual(["error", "boom", { kind: "page", key: "dev:r1", gid: "HAS_INTERFACE:out:Interface" }]);
  });

  it("turns off a page load when the view graph is full", () => {
    const detail = (): DetailState => ({ status: "ok", groups: [{ type: "HAS_INTERFACE", direction: "out", label: "Interface", count: 9 }] });
    const load = buildRows(input({ open: new Set(["n:d1", IFACE]), detail, full: true })).find((i) => i.kind === "more")!;
    expect(load.disabled).toBe(true);
    expect(itemText(adjacency(GRAPH), load)).toBe("Node limit reached");
  });

  it("shows a loading item and an error item for the node detail", () => {
    const loading = buildRows(input({ open: new Set(["n:d1"]), detail: () => ({ status: "loading" }) }));
    expect(loading.some((i) => i.key === "n:d1|loading")).toBe(true);
    const failed = buildRows(input({ open: new Set(["n:d1"]), detail: () => ({ status: "error", message: "no" }) }));
    const err = failed.find((i) => i.key === "n:d1|error")!;
    expect(err.retry).toEqual({ kind: "detail", key: "dev:r1" });
    // the result groups still show
    expect(failed.filter((i) => i.kind === "group")).toHaveLength(2);
  });

  it("shows 20 result items of a group, then a Show more item, and pinned items past the limit", () => {
    const g = hub(25);
    const group = "n:h|g:HAS_INTERFACE:out:Interface";
    const base = input({ open: new Set(["n:h", group]) }, g, [{ row: [], nodes: ["h"] }]);
    const kids = buildRows(base).filter((i) => i.parent === group);
    expect(kids).toHaveLength(21);
    expect(itemText(base.adj, kids[20])).toBe("Show 5 more");
    const more = buildRows({ ...base, limits: new Map([[group, 40]]) }).filter((i) => i.parent === group);
    expect(more).toHaveLength(25);
    const pinned = buildRows(base, undefined, new Set([`${group}|n:h24`])).filter((i) => i.parent === group);
    expect(pinned.map((i) => i.nodeId)).toContain("h24");
  });

  it("tags a node reached by a relationship the query did not return", () => {
    const grown = { ...GRAPH, relationships: [...GRAPH.relationships, { id: "x", type: "HAS_INTERFACE", start: "d1", end: "i2", properties: {} }] };
    const inp = { ...input({ open: new Set(["n:d1", IFACE]) }), adj: adjacency(grown) };
    const kids = buildRows(inp).filter((i) => i.parent === IFACE);
    expect(kids.map((k) => [k.nodeId, k.snapshot])).toEqual([["i1", false], ["i2", true]]);
  });
});

describe("row items", () => {
  const rows = [RESULT.data[0], { row: ["r9", ["a", "b"]], nodes: [], dropped: { nodes: ["x9"], relationships: [] } }];
  const withRows = (over: Partial<TreeInput> = {}) => {
    const r = rootsOf(rows, GRAPH);
    return input({
      roots: r.roots,
      rowsOfRoot: r.rowsOfRoot,
      top: r.top,
      pending: new Map([["d1", [0]]]),
      rowText: (i) => `row ${i}`,
      rowLoadable: (i) => i === 1,
      ...over,
    });
  };

  it("shows a row entry among the roots, in row order", () => {
    const items = buildRows(withRows());
    expect(items.map((i) => [i.key, i.kind, i.posinset, i.setsize])).toEqual([
      ["n:d1", "node", 1, 2],
      ["r:1", "row", 2, 2],
    ]);
    expect(items[1].load).toEqual([1]);
    expect(itemText(adjacency(GRAPH), items[1])).toBe("row 1  (not loaded)");
  });

  it("adds a Load rows item under a root with pending rows", () => {
    const items = buildRows(withRows({ open: new Set(["n:d1"]) }));
    const load = items.find((i) => i.key === "n:d1|rows")!;
    expect([load.kind, load.more, load.load, load.parent]).toEqual(["more", "rows", [0], "n:d1"]);
    expect(itemText(adjacency(GRAPH), load)).toBe("Load 1 row");
  });

  it("shows the state of a row load and turns it off at the row cap", () => {
    const loading = buildRows(withRows({ rowLoad: (k) => (k === "r:1" ? { status: "loading" } : undefined) }));
    expect(itemText(adjacency(GRAPH), loading[1])).toBe("row 1  (Loading)");
    const failed = buildRows(withRows({ rowLoad: () => ({ status: "error", message: "Not in the current snapshot" }) }));
    expect(failed[1].status).toBe("error");
    expect(itemText(adjacency(GRAPH), failed[1])).toBe("row 1  (Not in the current snapshot)");
    const full = buildRows(withRows({ rowsFull: true, open: new Set(["n:d1"]) }));
    expect(full.find((i) => i.key === "r:1")!.disabled).toBe(true);
    expect(itemText(adjacency(GRAPH), full.find((i) => i.key === "n:d1|rows")!)).toBe("Node limit reached");
  });
});

describe("summary", () => {
  it("shows up to 3 key properties of the primary label", () => {
    expect(summary(NODES.d1)).toBe("Juniper, MX204, router");
    expect(summary(NODES.i1)).toBe("phys, 9192");
    expect(summary(NODES.a1)).toBe("");
  });
});

describe("filterTree", () => {
  it("finds a closed match and opens the path to it", () => {
    const f = filterTree(input(), "10.0.0.2");
    const target = "n:d2|g:HAS_INTERFACE:out:Interface|n:i2|g:HAS_IP:out:IpAddress|n:a2";
    expect([...f.matches]).toEqual([target]);
    expect([...f.open]).toEqual([
      "n:d2",
      "n:d2|g:HAS_INTERFACE:out:Interface",
      "n:d2|g:HAS_INTERFACE:out:Interface|n:i2",
      "n:d2|g:HAS_INTERFACE:out:Interface|n:i2|g:HAS_IP:out:IpAddress",
    ]);
    expect(keys(input(), f.open, f.onPath)).toContain(target);
  });

  it("finds a node at any depth, once, from the nearest root", () => {
    const f = filterTree(input(), "10.0.0.0/31");
    expect([...f.matches]).toEqual([`${IFACE}|n:i1|g:HAS_IP:out:IpAddress|n:a1|g:IN:out:Prefix|n:p1`]);
    // a chain of 8 relationships under one root
    const chain = {
      nodes: Array.from({ length: 9 }, (_, i) => ({ id: `c${i}`, labels: ["Interface"], properties: { name: `c${i}` } })),
      relationships: Array.from({ length: 8 }, (_, i) => ({ id: `cr${i}`, type: "HAS_SUB", start: `c${i}`, end: `c${i + 1}`, properties: {} })),
      truncated: false,
    };
    const deep = filterTree(input({}, chain, [{ row: [], nodes: ["c0"] }]), "c8");
    expect(deep.matches.size).toBe(1);
    expect([...deep.matches][0].split("|n:")).toHaveLength(9);
  });

  it("keeps the branches to the nodes of the chosen types", () => {
    const f = filterTree(input(), { types: new Set(["IpAddress"]) });
    expect([...f.matches].map((k) => k.split("|").pop())).toEqual(["n:a1", "n:a2"]);
    expect(filterTree(input(), { text: "10.0.0.2", types: new Set(["Prefix"]) }).matches.size).toBe(0);
  });

  it("matches a property value as text without case, and a list on any item", () => {
    const g = {
      ...GRAPH,
      nodes: GRAPH.nodes.map((n) => (n.id === "i2" ? { ...n, properties: { ...n.properties, state: "Down", tags: ["core", "edge"] } } : n)),
    };
    const at = (f: Parameters<typeof filterTree>[1]) => [...filterTree(input({}, g), f).matches].map((k) => k.split("|").pop());
    expect(at({ property: "state", value: "down" })).toEqual(["n:i2"]);
    expect(at({ property: "state", value: "dow" })).toEqual([]);
    expect(at({ property: "tags", value: "edge" })).toEqual(["n:i2"]);
    expect(at({ property: "mtu" })).toEqual(["n:i1"]);
  });

  it("lists the labels and the property names of the view graph", () => {
    const adj = adjacency(GRAPH);
    expect(labelsOf(adj)).toEqual(["Device", "Interface", "IpAddress", "Prefix", "Site"]);
    expect(propertiesOf(adj, new Set(["Site"]))).toEqual(["code", "name", "uid"]);
  });

  it("takes the nearest root of each node, the first root in row order on a tie", () => {
    const near = nearestRoots(adjacency(GRAPH), ["d1", "d2"]);
    expect(near.get("s1")!.root).toBe("d1");
    expect(near.get("a2")!.root).toBe("d2");
    expect(near.get("p1")!.root).toBe("d1");
  });

  it("matches without case and ignores an empty filter", () => {
    expect(filterTree(input(), "JUNIPER").matches).toEqual(new Set(["n:d1"]));
    expect(filterTree(input(), "  ").matches.size).toBe(0);
  });
});

describe("keepFiltered", () => {
  it("hides the items off the path to a match and renumbers the kept siblings", () => {
    const f = filterTree(input(), "10.0.0.2");
    const kept = keepFiltered(buildRows(input(), f.open, f.onPath), f);
    const target = "n:d2|g:HAS_INTERFACE:out:Interface|n:i2|g:HAS_IP:out:IpAddress|n:a2";
    expect(kept.map((i) => i.key)).toEqual([
      "n:d2",
      "n:d2|g:HAS_INTERFACE:out:Interface",
      "n:d2|g:HAS_INTERFACE:out:Interface|n:i2",
      "n:d2|g:HAS_INTERFACE:out:Interface|n:i2|g:HAS_IP:out:IpAddress",
      target,
    ]);
    expect(kept.map((i) => [i.posinset, i.setsize])).toEqual(kept.map(() => [1, 1]));
  });

  it("keeps what an open match shows under it", () => {
    const f = filterTree(input(), "JUNIPER");
    const rows = buildRows(input({ open: new Set(["n:d1"]) }), f.open, f.onPath);
    const kept = keepFiltered(rows, f).map((i) => i.key);
    expect(kept[0]).toBe("n:d1");
    expect(kept).toEqual(rows.filter((i) => i.key.startsWith("n:d1")).map((i) => i.key));
    expect(kept).not.toContain("n:d2");
  });
});

describe("branchText", () => {
  it("writes the item and its visible children as plain text", () => {
    const inp = input({ open: new Set(["n:d1", IFACE]) });
    const items = buildRows(inp);
    expect(branchText(inp.adj, items, 0)).toBe(
      [
        "r1  Device  Juniper, MX204, router",
        "|-- HAS_INTERFACE to Interface (1)",
        "|   `-- ge-0/0/1  Interface  phys, 9192",
        "`-- LOCATED_IN to Site (1)",
      ].join("\n"),
    );
    expect(branchText(inp.adj, items, 1)).toBe("HAS_INTERFACE to Interface (1)\n`-- ge-0/0/1  Interface  phys, 9192");
  });
});

describe("reveal", () => {
  it("opens the path from the row root to each node of the row", () => {
    const adj = adjacency(GRAPH);
    const r = reveal(adj, ["d1", "d2"], "d1", ["i1", "a1", "p1", "s1"]);
    expect(r.keyOf.get("p1")).toBe(`${IFACE}|n:i1|g:HAS_IP:out:IpAddress|n:a1|g:IN:out:Prefix|n:p1`);
    expect(r.open.has(`${IFACE}|n:i1`)).toBe(true);
    expect(r.open.has(`${IFACE}|n:i1|g:HAS_IP:out:IpAddress|n:a1|g:IN:out:Prefix|n:p1`)).toBe(false);
    expect(r.missing).toEqual([]);
    const items = buildRows(input({ open: r.open }), undefined, r.pinned);
    expect(items.map((i) => i.key)).toContain(r.keyOf.get("p1"));
  });

  it("reports a node with no path from the root", () => {
    const g = { ...GRAPH, nodes: [...GRAPH.nodes, { id: "z", labels: ["Zone"], properties: {} }] };
    expect(reveal(adjacency(g), ["d1"], "d1", ["z"]).missing).toEqual(["z"]);
  });

  it("does not pass through another root", () => {
    const adj = adjacency(GRAPH);
    // the short way from d1 to i2 runs through the site and d2, and d2 is a root
    expect(findPath(adj, new Set(["d1"]), "d1", "i2")).toHaveLength(3);
    expect(findPath(adj, new Set(["d1", "d2"]), "d1", "i2")).toHaveLength(5);
    expect(findPath(adj, new Set(["d1", "d2"]), "d1", "i2", 4)).toBeNull();
  });

  it("reveals a node from the nearest root", () => {
    const r = revealNode(adjacency(GRAPH), ["d1", "d2"], "a2")!;
    expect(r.keyOf.get("a2")).toBe("n:d2|g:HAS_INTERFACE:out:Interface|n:i2|g:HAS_IP:out:IpAddress|n:a2");
  });
});

describe("size", () => {
  it("filters 2,000 loaded nodes in under 50 ms", () => {
    const g = hub(1999);
    const inp = input({}, g, [{ row: [], nodes: ["h"] }]);
    filterTree(inp, "eth"); // warm up
    const t0 = performance.now();
    const f = filterTree(inp, "eth");
    const ms = performance.now() - t0;
    expect(f.matches.size).toBe(1999);
    expect(ms).toBeLessThan(50);
  });

  it("builds 2,000 visible items in under 50 ms", () => {
    const g = hub(1999);
    const group = "n:h|g:HAS_INTERFACE:out:Interface";
    const inp = input({ open: new Set(["n:h", group]), limits: new Map([[group, 2000]]) }, g, [{ row: [], nodes: ["h"] }]);
    buildRows(inp); // warm up
    const t0 = performance.now();
    const items = buildRows(inp);
    const ms = performance.now() - t0;
    expect(items).toHaveLength(2001);
    expect(ms).toBeLessThan(50);
  });
});

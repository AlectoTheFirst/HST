/** The result of POST /queries/{key}/compare as a result card input. */

import type { QueryCompare, QueryResult, ResultGraph, RowState } from "../api/types";
import { MAX_ROW_GRAPH_NODES, mergeGraphs } from "./graphElements";

export const ROW_STATES: readonly RowState[] = ["added", "removed", "changed", "same"];

export interface CompareView {
  /** One state per row of the result. */
  states: readonly RowState[];
  /** The cells of the older run, per row. Only a changed row has them. */
  oldRows: readonly (readonly unknown[] | undefined)[];
  /** The indexes of the changed columns, per row. */
  changed: readonly (ReadonlySet<number> | undefined)[];
  counts: Readonly<Record<RowState, number>>;
  /** The ids of the nodes of the older run in the graph. */
  oldNodes: ReadonlySet<string>;
  /** The run ids of the older and the newer side. */
  snapshot: string;
  against: string;
}

/** The nodes of `old` that the removed rows touched and the newer graph does
 *  not hold, with the relationships between them. */
function removedPart(c: QueryCompare, newer: ReadonlySet<string>): ResultGraph | undefined {
  if (!c.old_graph) return undefined;
  const ids = new Set(c.rows.filter((r) => r.state === "removed").flatMap((r) => r.nodes ?? []));
  const nodes = c.old_graph.nodes.filter((n) => ids.has(n.id) && !newer.has(n.id));
  const kept = new Set([...nodes.map((n) => n.id), ...newer]);
  const relationships = c.old_graph.relationships.filter((r) => kept.has(r.start) && kept.has(r.end));
  return { nodes, relationships, truncated: c.old_graph.truncated };
}

/** The rows of both runs as 1 result. The graph holds the nodes of the newer
 *  run and the nodes of the removed rows, up to MAX_ROW_GRAPH_NODES.
 *  `truncated` is the `partial` of the comparison. */
export function compareResult(c: QueryCompare): { result: QueryResult; compare: CompareView } {
  const empty = { nodes: [], relationships: [], truncated: false };
  const newer = new Set((c.graph?.nodes ?? []).map((n) => n.id));
  const removed = removedPart(c, newer);
  const graph = c.graph || removed ? mergeGraphs(c.graph ?? empty, removed, MAX_ROW_GRAPH_NODES) : undefined;
  const inGraph = new Set((graph?.nodes ?? []).map((n) => n.id));
  const result: QueryResult = {
    columns: c.columns,
    data: c.rows.map((r) => ({ row: r.row, nodes: r.nodes, dropped: r.dropped })),
    truncated: c.partial,
    graph,
  };
  const compare: CompareView = {
    states: c.rows.map((r) => r.state),
    oldRows: c.rows.map((r) => r.old_row),
    changed: c.rows.map((r) => (r.changed_columns ? new Set(r.changed_columns.map((col) => c.columns.indexOf(col))) : undefined)),
    counts: c.counts,
    oldNodes: new Set((removed?.nodes ?? []).map((n) => n.id).filter((id) => inGraph.has(id))),
    snapshot: String(c.snapshot),
    against: String(c.against),
  };
  return { result, compare };
}

/** The run id that holds the nodes of row `i`. */
export function snapshotOfRow(compare: CompareView, i: number): string {
  return compare.states[i] === "removed" ? compare.snapshot : compare.against;
}

/** The states of the rows `rows` without "same", in the order of ROW_STATES. */
export function rootStates(compare: CompareView, rows: readonly number[] | undefined): RowState[] {
  const found = new Set((rows ?? []).map((i) => compare.states[i]));
  return ROW_STATES.filter((s) => s !== "same" && found.has(s));
}

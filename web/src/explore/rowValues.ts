/** The text of the result row values, for the Table cells, the Tree row items and the row filter. */

import type { ResultRow } from "../api/types";

/** A cell's values: a list of plain values item by item, so the table joins them with commas
 *  and names each device uid on its own; any other value as one item. */
export function cellItems(v: unknown): unknown[] {
  return Array.isArray(v) && v.every((x) => x === null || typeof x !== "object") ? v : [v];
}

/** A value as text on one line: a list joins its items with commas and a map lists its `key: value` pairs. A list
 *  or map inside another keeps its brackets, on the same line. No value adds a line break: the cell keeps the line
 *  breaks of a text value only. */
export function fmt(v: unknown, nested = false): string {
  if (v === null || v === undefined) return "";
  if (Array.isArray(v)) {
    const inner = v
      .map((x) => fmt(x, true))
      .filter((x) => x !== "")
      .join(", ");
    return nested ? `[${inner}]` : inner;
  }
  if (typeof v === "object") {
    const inner = Object.entries(v as Record<string, unknown>)
      .map(([k, x]) => `${k}: ${fmt(x, true)}`)
      .join(", ");
    return nested ? `{${inner}}` : inner;
  }
  return String(v);
}

/** The values of one cell as text, one string per list item. */
export function cellTexts(v: unknown): string[] {
  return cellItems(v)
    .map((x) => fmt(x))
    .filter((x) => x !== "");
}

/** A row as one line: its cells joined with commas, with `name` applied to each value. */
export function rowText(row: ResultRow, name: (text: string) => string = (t) => t): string {
  return row.row
    .map((v) => cellTexts(v).map(name).join(", "))
    .filter((x) => x !== "")
    .join(", ");
}

/** The row filter matches a row when a value, or the name the table shows for
 *  it, holds the text, without case. */
export function rowMatches(row: ResultRow, text: string, name: (text: string) => string = (t) => t): boolean {
  const needle = text.trim().toLowerCase();
  if (!needle) return true;
  return row.row.some((v) =>
    cellTexts(v).some((t) => t.toLowerCase().includes(needle) || name(t).toLowerCase().includes(needle)),
  );
}

/** The indexes of the rows the filter keeps, or null without a filter. */
export function keptRows(rows: readonly ResultRow[], text: string, name?: (text: string) => string): number[] | null {
  if (!text.trim()) return null;
  const out: number[] = [];
  rows.forEach((r, i) => {
    if (rowMatches(r, text, name)) out.push(i);
  });
  return out;
}

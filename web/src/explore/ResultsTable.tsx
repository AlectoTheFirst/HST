/** The server caps the rows at MAX_ROWS in tables.py. */

import { useId, useState } from "react";
import type { QueryResult } from "../api/types";
import { useNamer } from "../shell/deviceNames";
import type { CompareView } from "./compareModel";
import { pickable, type PickMode } from "./resultSelection";
import { cellTexts } from "./rowValues";

/** The row count line, also used by the result card head. */
export function rowCountText(result: QueryResult | null): string {
  const n = result?.data.length ?? 0;
  return result ? `${n} row${n === 1 ? "" : "s"}` : "Result";
}

/**
 * With `onPick`, the rows can be picked: a click picks one row,
 * Shift-click adds the range from the last pick, Ctrl-click or Cmd-click adds or
 * removes one row. The table is then one tab stop: Up and Down move the row
 * cursor, Space picks, Shift+Space adds the range, Ctrl+Space adds or removes.
 * A row without a row node index cannot be picked. `hits` marks the rows of the
 * focused node.
 *
 * `bare` leaves out the row count and the truncation notice, for an owner that
 * shows them in its own head. `shown` holds the indexes of the rows to show, in
 * row order. The cursor, the picks and the row ids keep the row index.
 *
 * With `compare`, the first column holds the state of each row, and a changed
 * cell holds the value of the older run and the value of the newer run.
 */
export function ResultsTable({ result, picked, hits, onPick, shown, compare, bare = false }: {
  result: QueryResult | null;
  picked?: ReadonlySet<number>;
  hits?: ReadonlySet<number>;
  onPick?: (index: number, mode: PickMode) => void;
  shown?: readonly number[] | null;
  compare?: CompareView;
  bare?: boolean;
}) {
  // a device uid in a cell shows as the hostname, with the uid in the tooltip
  const name = useNamer();
  const rowCount = result?.data.length ?? 0;
  const order = shown ?? result?.data.map((_, i) => i) ?? [];
  const idBase = useId();
  const [cursor, setCursor] = useState(0);
  const selectable = !!onPick && !!result && result.data.some((r) => pickable(r));
  // the cursor is a position in `order`
  const pos = Math.min(cursor, Math.max(0, order.length - 1));
  const at = order[pos] ?? 0;

  function onKeyDown(e: React.KeyboardEvent) {
    if (!result || !onPick || order.length === 0) return;
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      setCursor(Math.max(0, Math.min(order.length - 1, pos + (e.key === "ArrowDown" ? 1 : -1))));
    } else if (e.key === "Home" || e.key === "End") {
      e.preventDefault();
      setCursor(e.key === "Home" ? 0 : order.length - 1);
    } else if (e.key === " ") {
      e.preventDefault();
      onPick(at, e.shiftKey ? "range" : e.ctrlKey || e.metaKey ? "toggle" : "one");
    }
  }

  return (
    <div className="results">
      {!bare && <div className="eyebrow tabletitle">{rowCountText(result)}</div>}
      {!bare && result && result.truncated && (
        <div className="results-truncated" role="status">
          More than {rowCount} rows
        </div>
      )}
      {!result || order.length === 0 ? (
        <div className="tableempty">{result ? "No rows" : "No result"}</div>
      ) : (
        <table
          {...(selectable
            ? {
                role: "grid",
                "aria-multiselectable": true,
                "aria-label": "Result rows",
                tabIndex: 0,
                "aria-activedescendant": `${idBase}-r${at}`,
                onKeyDown,
                className: "rt-selectable",
              }
            : {})}
        >
          <thead>
            <tr>
              {compare && <th>State</th>}
              {result.columns.map((c) => (
                <th key={c}>{c}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {/* rows are never reordered */}
            {order.map((i) => [result.data[i], i] as const).map(([d, i], p) => (
              <tr
                key={i}
                {...(selectable
                  ? {
                      id: `${idBase}-r${i}`,
                      "aria-selected": picked?.has(i) ?? false,
                      "aria-disabled": pickable(d) ? undefined : true,
                      className: [
                        picked?.has(i) ? "rt-picked" : "",
                        hits?.has(i) ? "rt-hit" : "",
                        i === at ? "rt-cursor" : "",
                        pickable(d) ? "rt-pickable" : "",
                      ].filter(Boolean).join(" ") || undefined,
                      onMouseDown: (e: React.MouseEvent) => {
                        // no text selection on Shift-click
                        if (e.shiftKey) e.preventDefault();
                      },
                      onClick: (e: React.MouseEvent) => {
                        setCursor(p);
                        onPick?.(i, e.shiftKey ? "range" : e.ctrlKey || e.metaKey ? "toggle" : "one");
                      },
                    }
                  : {})}
              >
                {compare && <td className={`rt-state rt-state-${compare.states[i]}`}>{compare.states[i]}</td>}
                {d.row.map((v, j) => {
                  const values = cellTexts(v);
                  const text = values.join(", ");
                  const shown = values.map(name).join(", ");
                  const old = compare?.changed[i]?.has(j) ? cellTexts(compare.oldRows[i]?.[j]).map(name).join(", ") || "none" : null;
                  return (
                    <td key={j} className={j > 0 ? "dim" : undefined} title={shown === text ? undefined : text}>
                      {old === null ? (
                        shown
                      ) : (
                        <>
                          <del className="rt-old">{old}</del> <ins className="rt-new">{shown}</ins>
                        </>
                      )}
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

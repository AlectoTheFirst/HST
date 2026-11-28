"""The row comparison of one catalog query in 2 runs. It imports no framework.

A side is a table of `run_readonly`: `columns`, `data` with a `row` list per
row, and `truncated`. The comparison reads the visible columns only. The
`nodes` and `dropped` ids of a row hold element ids, and each run has its own
element ids.
"""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from typing import Any

ADDED = "added"
REMOVED = "removed"
CHANGED = "changed"
SAME = "same"


_FINAL_LIMIT = re.compile(r"\bLIMIT\s+(\d+)\s*$", re.IGNORECASE)


def row_limit(cypher: str) -> int | None:
    """The row count of the `LIMIT` that ends `cypher`, or None."""
    match = _FINAL_LIMIT.search(cypher.strip())
    return int(match.group(1)) if match else None


def _norm(value: Any) -> Any:
    """A cell value in the form that the comparison uses. A list is sorted.
    A `collect(DISTINCT ...)` list holds its values in no fixed order."""
    if isinstance(value, list):
        return sorted((_norm(v) for v in value), key=lambda v: json.dumps(v, sort_keys=True, default=str))
    if isinstance(value, dict):
        return {k: _norm(v) for k, v in value.items()}
    return value


def _fingerprint(values: list[Any]) -> str:
    return json.dumps([_norm(v) for v in values], sort_keys=True, default=str)


def _keyed(rows: list[dict[str, Any]], at: list[int]) -> dict[str, dict[str, Any]] | None:
    """The rows by the fingerprint of their key cells, or None when 2 rows share a key."""
    out: dict[str, dict[str, Any]] = {}
    for row in rows:
        k = _fingerprint([row["row"][i] for i in at])
        if k in out:
            return None
        out[k] = row
    return out


def compare_tables(
    old: dict[str, Any], new: dict[str, Any], key: list[str] | None = None, limit: int | None = None
) -> dict[str, Any]:
    """The rows of `new` and `old` with a state each.

    With `key`, the rows pair on the key columns. A pair whose other cells
    differ is `changed`, and `changed_columns` names those columns. The
    comparison uses the whole row as the identity when `key` is None, when a key
    column is not in `columns`, or when 2 rows of one side share a key. The
    states are then `added`, `removed` and `same`, and `key` in the answer is
    None.

    The rows of `new` come first, in their order, and then the removed rows in
    the order of `old`. A `changed` row holds the old cells in `old_row`.
    `partial` is true when a side holds fewer rows than the query matched,
    or holds `limit` rows or more. `limit` is the `LIMIT` of the query.
    """
    columns = list(new["columns"])
    if list(old["columns"]) != columns:
        raise ValueError("the 2 tables have different columns")
    old_rows, new_rows = list(old["data"]), list(new["data"])
    partial = bool(old.get("truncated") or new.get("truncated"))
    if limit is not None and max(len(old_rows), len(new_rows)) >= limit:
        partial = True

    used: list[str] | None = None
    rows: list[dict[str, Any]] = []
    if key and all(c in columns for c in key):
        at = [columns.index(c) for c in key]
        old_by, new_by = _keyed(old_rows, at), _keyed(new_rows, at)
        if old_by is not None and new_by is not None:
            used = list(key)
            rest = [i for i in range(len(columns)) if i not in at]
            for k, row in new_by.items():
                before = old_by.get(k)
                if before is None:
                    rows.append({"state": ADDED, **row})
                    continue
                diff = [columns[i] for i in rest if _norm(row["row"][i]) != _norm(before["row"][i])]
                if diff:
                    rows.append({"state": CHANGED, **row, "old_row": before["row"], "changed_columns": diff})
                else:
                    rows.append({"state": SAME, **row})
            rows.extend({"state": REMOVED, **row} for k, row in old_by.items() if k not in new_by)

    if used is None:
        left: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for row in old_rows:
            left[_fingerprint(row["row"])].append(row)
        for row in new_rows:
            match = left.get(_fingerprint(row["row"]))
            rows.append({"state": SAME if match else ADDED, **row})
            if match:
                match.pop(0)
        rest_old = {id(r) for group in left.values() for r in group}
        rows.extend({"state": REMOVED, **row} for row in old_rows if id(row) in rest_old)

    counts = Counter(r["state"] for r in rows)
    return {
        "columns": columns,
        "key": used,
        "rows": rows,
        "counts": {s: counts.get(s, 0) for s in (ADDED, REMOVED, CHANGED, SAME)},
        "partial": partial,
    }

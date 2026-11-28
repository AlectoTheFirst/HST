"""The row comparison of one catalog query in 2 runs."""

from __future__ import annotations

import re

import pytest

from hst.queries import ROW_KEYS, catalog
from hst.query_compare import compare_tables, row_limit


def _table(rows, columns=("device", "peer", "state", "vrfs"), truncated=False):
    return {
        "columns": list(columns),
        "data": [{"row": list(r), "nodes": ["4:x:1"]} for r in rows],
        "truncated": truncated,
    }


def _states(result):
    return [(r["state"], r["row"][:2]) for r in result["rows"]]


def test_keyed_rows_are_added_removed_changed_and_same():
    old = _table([["a", "1", "up", ["x"]], ["a", "2", "up", []], ["b", "1", "up", []]])
    new = _table([["a", "1", "down", ["x"]], ["b", "1", "up", []], ["c", "1", "up", []]])
    result = compare_tables(old, new, ["device", "peer"])
    assert result["key"] == ["device", "peer"]
    assert _states(result) == [
        ("changed", ["a", "1"]),
        ("same", ["b", "1"]),
        ("added", ["c", "1"]),
        ("removed", ["a", "2"]),
    ]
    changed = result["rows"][0]
    assert changed["old_row"] == ["a", "1", "up", ["x"]] and changed["changed_columns"] == ["state"]
    assert result["counts"] == {"added": 1, "removed": 1, "changed": 1, "same": 1}
    assert result["partial"] is False


def test_a_list_cell_in_another_order_is_the_same():
    old = _table([["a", "1", "up", ["x", "y"]]])
    new = _table([["a", "1", "up", ["y", "x"]]])
    assert _states(compare_tables(old, new, ["device", "peer"])) == [("same", ["a", "1"])]
    assert _states(compare_tables(old, new)) == [("same", ["a", "1"])]


@pytest.mark.parametrize("key", [None, ["device"], ["device", "missing"]])
def test_without_a_usable_key_the_whole_row_is_the_identity(key):
    old = _table([["a", "1", "up", []], ["a", "1", "up", []], ["a", "2", "up", []]])
    new = _table([["a", "1", "up", []], ["a", "2", "down", []]])
    result = compare_tables(old, new, key)
    assert result["key"] is None
    assert _states(result) == [
        ("same", ["a", "1"]),
        ("added", ["a", "2"]),
        ("removed", ["a", "1"]),
        ("removed", ["a", "2"]),
    ]


def test_a_truncated_side_makes_the_comparison_partial():
    assert compare_tables(_table([], truncated=True), _table([]))["partial"] is True
    assert compare_tables(_table([]), _table([], truncated=True))["partial"] is True


def test_tables_with_other_columns_are_refused():
    with pytest.raises(ValueError):
        compare_tables(_table([], columns=("a",)), _table([], columns=("b",)))


def _final_return(cypher: str) -> str:
    """The text from the last RETURN outside braces."""
    depth, at = 0, 0
    for i, ch in enumerate(cypher):
        depth += {"{": 1, "}": -1}.get(ch, 0)
        if depth == 0 and cypher.startswith("RETURN", i):
            at = i
    return cypher[at:]


def test_each_row_key_column_is_a_column_of_its_entry():
    entries = {e["key"]: e for e in catalog()}
    assert set(ROW_KEYS) <= set(entries)
    for key, columns in ROW_KEYS.items():
        assert entries[key]["row_key"] == columns
        tail = _final_return(entries[key]["cypher"])
        for column in columns:
            alias = rf"(\bAS {column}\b|RETURN (DISTINCT )?{column}\b|, {column}\b)"
            assert re.search(alias, tail), (key, column)


def test_a_side_at_the_limit_of_the_query_makes_the_comparison_partial():
    rows = [["a", str(i), "up", []] for i in range(3)]
    assert compare_tables(_table(rows), _table(rows[:1]), limit=3)["partial"] is True
    assert compare_tables(_table(rows), _table(rows[:1]), limit=4)["partial"] is False
    assert row_limit("MATCH (n) RETURN n ORDER BY n.x\nLIMIT 1000\n") == 1000
    assert row_limit("MATCH (n) CALL { MATCH (m) RETURN m LIMIT 1 } RETURN n") is None

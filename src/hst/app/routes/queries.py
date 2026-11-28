"""The canned-query catalog and its runner. Only declared params reach Cypher."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from hst.app.auth import require_permission
from hst.app.routes.explore import named_snap, products_present
from hst.app.tables import run_readonly
from hst.queries import catalog
from hst.query_compare import compare_tables, row_limit

router = APIRouter()


class RunBody(BaseModel):
    params: dict[str, str] = {}
    # The run id to read. The current snapshot is read when it is left out.
    snapshot: str | None = None


@router.get("/queries", dependencies=[Depends(require_permission("graph.read"))])
def list_catalog(request: Request) -> dict:
    """The catalog for the pinned run. An entry keyed on a vendor product is
    left out when the run holds no data for it. When presence is not known,
    every entry is listed and `products` is left out."""
    present = products_present(request)
    entries = []
    for entry in catalog():
        product = entry.pop("requires", None)
        if present is not None and product is not None and product not in present:
            continue
        entries.append(entry)
    body: dict = {"queries": entries}
    if present is not None:
        body["products"] = sorted(present)
    return body


def _entry_params(key: str, given_params: dict[str, str]) -> tuple[dict, dict[str, str]]:
    """The catalog entry `key` and the declared params of the call."""
    q = next((q for q in catalog() if q["key"] == key), None)
    if q is None:
        raise HTTPException(404, detail=f"no query {key!r}")
    declared = {p["name"] for p in q.get("params", [])}
    # An optional param that is left out binds "". For the device filter, "" matches any device.
    optional = {p["name"] for p in q.get("params", []) if p.get("optional")}
    given = {**dict.fromkeys(optional, ""), **given_params}
    # A required param that is absent or blank is missing. The detail names it
    # by the label that the form shows.
    labels = {p["name"]: p.get("label") or p["name"] for p in q.get("params", [])}
    missing = {
        name
        for name in declared - optional
        if name not in given or (isinstance(given[name], str) and not given[name].strip())
    }
    if missing:
        raise HTTPException(400, detail=f"missing params: {', '.join(sorted(labels[n] for n in missing))}")
    # Only the declared params come from the caller.
    return q, {k: v for k, v in given.items() if k in declared}


def _require_snap(q: dict) -> None:
    if "$snap" not in q["cypher"]:
        raise HTTPException(400, detail=f"the query {q['key']!r} reads no snapshot")


@router.post("/queries/{key}", dependencies=[Depends(require_permission("graph.read"))])
def run_canned(request: Request, key: str, body: RunBody | None = None) -> dict:
    q, params = _entry_params(key, body.params if body else {})
    if not (body and body.snapshot):
        return run_readonly(request.app.state.settings, q["cypher"], params, trusted=True, graph=True)
    _require_snap(q)
    with named_snap(request, body.snapshot) as snap:
        return run_readonly(
            request.app.state.settings, q["cypher"], {**params, "snap": snap}, trusted=True, graph=True
        )


class CompareBody(BaseModel):
    params: dict[str, str] = {}
    # The run id of the older side.
    snapshot: str = Field(min_length=1)
    # The run id of the newer side. The current snapshot is the newer side when it is left out.
    against: str | None = None


@router.post("/queries/{key}/compare", dependencies=[Depends(require_permission("graph.read"))])
def compare_canned(request: Request, key: str, body: CompareBody) -> dict:
    """The rows of the query in the run `snapshot` and in the run `against`,
    with a state per row (query_compare.py). `graph` holds the nodes of the
    newer side and `old_graph` the nodes of the older side. The `nodes` of a
    removed row are ids of `old_graph`."""
    q, params = _entry_params(key, body.params)
    _require_snap(q)
    settings = request.app.state.settings
    with named_snap(request, body.snapshot) as old_snap, named_snap(request, body.against) as new_snap:
        old = run_readonly(settings, q["cypher"], {**params, "snap": old_snap}, trusted=True, graph=True)
        new = run_readonly(settings, q["cypher"], {**params, "snap": new_snap}, trusted=True, graph=True)
    try:
        result = compare_tables(old, new, q.get("row_key"), row_limit(q["cypher"]))
    except ValueError as exc:
        raise HTTPException(409, detail=str(exc)) from exc
    return {
        **result,
        "snapshot": old_snap,
        "against": new_snap,
        "graph": new.get("graph"),
        "old_graph": old.get("graph"),
    }

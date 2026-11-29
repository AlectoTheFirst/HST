"""The FIB rows that a VeloCloud forwarding boundary decides, read from the graph of the
VeloCloud collector (`analysis_model.sdwan_routes`)."""

from __future__ import annotations

import ipaddress
from collections import defaultdict

from tests.test_vsx_completion import inventory

from hst.analysis_model.sdwan_routes import SDWAN_SOURCE, GraphFacts, boundary_rows
from hst.collectors.velocloud import normalize_velocloud, rib_rows

from .test_velocloud import BR, BR_CORP, HUB, HUB_CORP, _overlay_raw

SEGMENT = "vco:ent-1:segment:1"


def _host(text: str) -> list[tuple[int, int, int]]:
    value = int(ipaddress.ip_address(text))
    return [(4, value, value)]


def _setup():
    raw = _overlay_raw()
    graph = inventory(normalize_velocloud(raw))
    observed: dict[str, list[dict]] = defaultdict(list)
    for row in rib_rows(raw):
        observed[row["context_uid"]].append(row)
    return graph, observed


def test_the_graph_reads_the_boundary_of_the_branch_in_its_segment():
    graph, _observed = _setup()

    boundary = GraphFacts(graph).boundary(BR, BR_CORP)

    assert boundary is not None
    assert boundary["segment_uid"] == SEGMENT and boundary["segment_name"] == "corp"
    assert {row["far_dev"] for row in GraphFacts(graph).tunnels(BR, SEGMENT)} == {HUB}


def test_a_destination_in_the_lan_of_the_hub_takes_the_tunnels_to_the_table_of_the_hub():
    graph, observed = _setup()

    rows = boundary_rows(graph, observed, BR_CORP, BR, _host("10.20.20.10"), sources=_host("10.10.10.10"))

    assert rows
    assert {row["sdwan_context"] for row in rows} == {HUB_CORP}
    assert {(row["prefix"], row["source"]) for row in rows} == {("10.20.20.10/32", SDWAN_SOURCE)}
    assert all(row["sdwan_tunnel"] for row in rows)


def test_a_reply_from_the_hub_takes_the_tunnels_to_the_table_of_the_branch():
    graph, observed = _setup()

    rows = boundary_rows(graph, observed, HUB_CORP, HUB, _host("10.10.10.10"), sources=_host("10.20.20.10"))

    assert rows
    assert {row["sdwan_context"] for row in rows} == {BR_CORP}


def test_a_context_without_a_boundary_has_no_boundary_rows():
    graph, observed = _setup()

    assert boundary_rows(graph, observed, "vrf:none", BR, _host("10.20.20.10")) is None

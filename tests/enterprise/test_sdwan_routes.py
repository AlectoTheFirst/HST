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


def _overlay_network(observed):
    from hst.impact.evaluate import Interface, Network
    from hst.simul.rib import RibInput

    from .test_network_compile import _Gates

    contexts = [
        {"uid": BR_CORP, "device_uid": BR, "platform": "velocloud-edge"},
        {"uid": HUB_CORP, "device_uid": HUB, "platform": "velocloud-edge"},
    ]
    connected = [
        {"context_uid": BR_CORP, "prefix": "10.10.10.0/24", "interface": "users"},
        {"context_uid": HUB_CORP, "prefix": "10.20.20.0/24", "interface": "servers"},
    ]
    interfaces = (
        Interface(BR, "if:br:users", "users", BR_CORP, ("10.10.10.0/24",), ("10.10.10.1",)),
        Interface(HUB, "if:hub:servers", "servers", HUB_CORP, ("10.20.20.0/24",), ("10.20.20.1",)),
    )
    return Network(
        RibInput(contexts=contexts, connected=connected, observed_rib=dict(observed)), interfaces, _Gates()
    )


def test_the_branch_routes_a_flow_to_the_hub_lan_into_the_table_of_the_hub():
    from hst.analysis_model.network import normalize_network
    from hst.impact.evaluate import Member, RequestSet, Service, member

    graph, observed = _setup()
    request = RequestSet(
        "branch to hub",
        tuple(_host("10.10.10.10")),
        "hub",
        (Member("hub-server", tuple(_host("10.20.20.10"))),),
        member("hub-server"),
        Service(frozenset({6}), ((0, 443, 443),)),
        source_context=BR_CORP,
    )

    model = normalize_network(_overlay_network(observed), graph, request, request.members[0], "estate")

    targets = {
        edge.target.location
        for node in model.nodes
        if node.key.location.startswith(f"routing:{BR_CORP}:")
        for edge in node.edges
        if edge.uid.startswith(f"fib:{BR_CORP}:10.20.20.10/32")
    }
    assert targets and all(target.startswith(f"routing:{HUB_CORP}:ingress:") for target in targets)

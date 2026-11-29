"""The FIB rows that a VeloCloud forwarding boundary decides, read from the graph of the
VeloCloud collector (`analysis_model.sdwan_routes`)."""

from __future__ import annotations

import ipaddress
from collections import defaultdict

from tests.test_vsx_completion import inventory

from hst.analysis_model.sdwan_routes import SDWAN_SOURCE, GraphFacts, boundary_rows
from hst.collectors.util import lpm_columns
from hst.collectors.velocloud import normalize_velocloud, rib_rows

from .test_velocloud import BR, BR_GLOBAL, HUB, HUB_GLOBAL, _overlay_raw

# The profile of the collector test payload names the hub in the Global Segment.
SEGMENT = "vco:ent-1:segment:0"


def _host(text: str) -> list[tuple[int, int, int]]:
    value = int(ipaddress.ip_address(text))
    return [(4, value, value)]


def _setup():
    raw = _overlay_raw()
    graph = inventory(normalize_velocloud(raw))
    observed: dict[str, list[dict]] = defaultdict(list)
    for row in rib_rows(raw):
        observed[row["context_uid"]].append(row)
    # The Overlay Flow Control row of the branch LAN in the Global Segment.
    observed[BR_GLOBAL].append(
        {
            "device_uid": BR,
            "vrf": "Global Segment",
            "context_uid": BR_GLOBAL,
            "prefix": "10.10.10.0/24",
            "next_hop": None,
            "next_hop_context_uid": None,
            "interface": "users",
            "protocol": "connected",
            "discard": None,
            "metric": 0,
            **lpm_columns("10.10.10.0/24"),
        }
    )
    return graph, observed


def test_the_graph_reads_the_boundary_of_the_branch_in_its_segment():
    graph, _observed = _setup()

    boundary = GraphFacts(graph).boundary(BR, BR_GLOBAL)

    assert boundary is not None
    assert boundary["segment_uid"] == SEGMENT and boundary["segment_name"] == "Global Segment"
    assert {row["far_dev"] for row in GraphFacts(graph).tunnels(BR, SEGMENT)} == {HUB}


def test_a_destination_in_the_lan_of_the_hub_takes_the_tunnels_to_the_table_of_the_hub():
    graph, observed = _setup()

    rows = boundary_rows(graph, observed, BR_GLOBAL, BR, _host("10.20.20.10"), sources=_host("10.10.10.10"))

    assert rows
    assert {row["sdwan_context"] for row in rows} == {HUB_GLOBAL}
    assert {(row["prefix"], row["source"]) for row in rows} == {("10.20.20.10/32", SDWAN_SOURCE)}
    assert all(row["sdwan_tunnel"] for row in rows)


def test_a_reply_from_the_hub_takes_the_tunnels_to_the_table_of_the_branch():
    graph, observed = _setup()

    rows = boundary_rows(graph, observed, HUB_GLOBAL, HUB, _host("10.10.10.10"), sources=_host("10.20.20.10"))

    assert rows
    assert {row["sdwan_context"] for row in rows} == {BR_GLOBAL}


def test_a_context_without_a_boundary_has_no_boundary_rows():
    graph, observed = _setup()

    assert boundary_rows(graph, observed, "vrf:none", BR, _host("10.20.20.10")) is None


def _overlay_network(observed):
    from hst.impact.evaluate import Interface, Network
    from hst.simul.rib import RibInput

    from .test_network_compile import _Gates

    contexts = [
        {"uid": BR_GLOBAL, "device_uid": BR, "platform": "velocloud-edge"},
        {"uid": HUB_GLOBAL, "device_uid": HUB, "platform": "velocloud-edge"},
    ]
    connected = [
        {"context_uid": BR_GLOBAL, "prefix": "10.10.10.0/24", "interface": "users"},
        {"context_uid": HUB_GLOBAL, "prefix": "10.20.20.0/24", "interface": "servers"},
    ]
    interfaces = (
        Interface(BR, "if:br:users", "users", BR_GLOBAL, ("10.10.10.0/24",), ("10.10.10.1",)),
        Interface(HUB, "if:hub:servers", "servers", HUB_GLOBAL, ("10.20.20.0/24",), ("10.20.20.1",)),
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
        source_context=BR_GLOBAL,
    )

    model = normalize_network(_overlay_network(observed), graph, request, request.members[0], "estate")

    targets = {
        edge.target.location
        for node in model.nodes
        if node.key.location.startswith(f"routing:{BR_GLOBAL}:")
        for edge in node.edges
        if edge.uid.startswith(f"fib:{BR_GLOBAL}:10.20.20.10/32")
    }
    assert targets and all(target.startswith(f"routing:{HUB_GLOBAL}:ingress:") for target in targets)


def _decided(monkeypatch, routes, prefix=None):
    from hst.analysis_model import sdwan_routes

    info = {"why": "the rules decide", "segment_id": 0, "segment_name": "Global Segment", "prefix": prefix}
    monkeypatch.setattr(sdwan_routes, "boundary_routes", lambda *args, **kwargs: (routes, info))


def _tunnel(uid, far_dev, far_kind="IpAddress"):
    return {
        "kind": "SDWAN_TUNNEL",
        "tunnel_uid": uid,
        "sdwan": {
            "tunnel_uid": uid,
            "tunnel_name": uid,
            "far_dev": far_dev,
            "far_kind": far_kind,
            "far_uid": None,
        },
    }


def test_a_boundary_with_no_candidate_gives_an_undecided_row(monkeypatch):
    graph, observed = _setup()
    _decided(monkeypatch, [])

    (row,) = boundary_rows(graph, observed, BR_GLOBAL, BR, _host("10.20.20.10"))

    assert row["sdwan_unknown"] == "the rules decide" and not row.get("sdwan_context")


def test_a_tunnel_to_a_cloud_gateway_gives_an_undecided_row(monkeypatch):
    graph, observed = _setup()
    _decided(monkeypatch, [_tunnel("tun:gw", None, "SdwanGateway")])

    (row,) = boundary_rows(graph, observed, BR_GLOBAL, BR, _host("8.8.8.8"))

    assert row["sdwan_unknown"] and row["sdwan_tunnel"] == "tun:gw"


def test_an_undecided_rule_with_another_action_gives_a_second_row_for_the_prefix(monkeypatch):
    graph, observed = _setup()
    direct = {"kind": "SDWAN_DIRECT", "next_hop": "198.51.100.1", "egress_name": "GE2", "next_hop_vrf": None}
    _decided(monkeypatch, [_tunnel("tun:hub", HUB), direct])

    rows = boundary_rows(graph, observed, BR_GLOBAL, BR, _host("8.8.8.8"))

    assert {row["prefix"] for row in rows} == {"8.8.8.8/32"}
    assert sorted((row.get("sdwan_context"), row.get("next_hop")) for row in rows) == sorted(
        [(HUB_GLOBAL, None), (None, "198.51.100.1")]
    )


def test_an_own_route_that_is_as_long_as_the_decided_prefix_routes_the_destination(monkeypatch):
    graph, observed = _setup()
    _decided(monkeypatch, [_tunnel("tun:hub", HUB)], prefix="10.20.20.0/24")
    own = [{"prefix": "10.20.0.0/16"}]

    assert boundary_rows(graph, observed, BR_GLOBAL, BR, _host("10.20.20.10"), own=own)
    assert (
        boundary_rows(graph, observed, BR_GLOBAL, BR, _host("10.20.20.10"), own=[{"prefix": "10.20.20.0/24"}])
        == []
    )


def test_a_changed_network_has_no_boundary_rows():
    from dataclasses import replace

    from hst.analysis_model.network import _boundary_rows
    from hst.impact.evaluate import Member, RequestSet, member

    graph, observed = _setup()
    network = _overlay_network(observed)
    request = RequestSet(
        "branch to hub",
        tuple(_host("10.10.10.10")),
        "hub",
        (Member("hub-server", tuple(_host("10.20.20.10"))),),
        member("hub-server"),
        source_context=BR_GLOBAL,
    )

    assert _boundary_rows(network, graph, request, 4, None, (), {})
    assert _boundary_rows(replace(network, baseline=network), graph, request, 4, None, (), {}) == {}


def test_the_assumptions_name_the_contexts_of_the_tunnel_hops():
    from hst.assessment.symbolic_evaluation import sdwan_assumptions

    tunnels, cost = sdwan_assumptions({BR_GLOBAL})

    assert tunnels.startswith(f"SDWAN_TUNNELS: the configured tunnels of {BR_GLOBAL} ")
    assert cost.startswith("SDWAN_EXIT_COST: ")

"""The Webshop connections of the demo estate evaluate on its published snapshot."""

from __future__ import annotations

import importlib
import ipaddress
import os
from dataclasses import replace

import pytest

URI = os.environ.get("NEO4J_TEST_URI")
CTX1 = "vrf:aci:fab-dc1:tn-PROD:CTX1"
LEAF = "dev:dc1-leaf-05"
FIRST_FRAGMENTS = (("fragment_offset", ((0, 0),)),)

pytestmark = [pytest.mark.db, pytest.mark.skipif(not URI, reason="NEO4J_TEST_URI not set")]


@pytest.fixture(scope="module")
def demo(tmp_path_factory):
    """The published demo estate, read through the session of its snapshot."""
    from tests.support.demo_published import pinned_demo, published_demo

    if os.environ.get("HST_SYMBOLIC_REQUIRE") == "1":
        importlib.import_module("dd.cudd")
    else:
        pytest.importorskip("dd.cudd", reason="native symbolic wheel required for these tests")
    with (
        published_demo(URI or "", tmp_path_factory.mktemp("demo-webshop")) as (settings, reference),
        pinned_demo(settings, reference) as pinned,
    ):
        yield pinned


def _ivals(*texts: str):
    networks = [ipaddress.ip_network(text) for text in texts]
    return tuple((4, int(n.network_address), int(n.broadcast_address)) for n in networks)


def _api_to_db(port: int = 5432):
    from hst.impact.evaluate import Member, RequestSet, Service, member

    # fixtures/demo-enterprise/apps/webshop.yaml: the API tier to webshop-db-01
    return RequestSet(
        "webshop api to db",
        _ivals(*(f"10.1.11.{host}" for host in range(11, 16))),
        "db",
        (Member("webshop-db-01", _ivals("10.1.12.11")),),
        member("webshop-db-01"),
        Service(frozenset({6}), ((0, port, port),)),
        success="session",
    )


def _clients_to_vip():
    from hst.impact.evaluate import Member, RequestSet, Service, member

    return RequestSet(
        "webshop clients to vip",
        _ivals("10.11.10.0/24", "10.13.10.0/24", "10.16.10.0/24"),
        "frontend",
        (Member("webshop-vip", _ivals("10.1.30.10")),),
        member("webshop-vip"),
        Service(frozenset({6}), ((0, 443, 443),)),
        success="session",
    )


def _answer(network, graph, request) -> tuple[str, tuple[str, ...], tuple[str, ...]]:
    """The verdict, the gaps and the assumptions of the answer."""
    from hst.assessment.symbolic_evaluation import SymbolicEvaluation
    from hst.assessment.symbolic_results import outcome

    with SymbolicEvaluation(graph, "demo") as engine:
        answer = engine.answer_network(network, request, "possible")
        return outcome(answer)["verdict"], tuple(sorted(answer.gaps)), answer.assumptions


def _verdict(network, graph, request) -> tuple[str, tuple[str, ...]]:
    return _answer(network, graph, request)[:2]


def _forward_walk(network, graph, request):
    """The forward model of the request's one member and its walk, summarized
    while the native manager is open."""
    from hst.analysis_model.compile import compile_model
    from hst.analysis_model.network import normalize_request_network
    from hst.assessment.symbolic_evaluation import member_packets
    from hst.impact.symbolic_walk import walk
    from hst.symbolic import HeaderSchema, SymbolicManager

    (target,) = request.members
    source = normalize_request_network(network, graph, request, "demo")[target.name]
    with SymbolicManager(HeaderSchema.ipv4()) as manager:
        packets = member_packets(manager, request, target)
        result = walk(compile_model(source, manager, packets.known_fields), packets, request_id="webshop")
        gaps = {
            (
                gap.code,
                gap.state.location if gap.state else None,
                gap.state.stage if gap.state else None,
                gap.state.context.firewall_instance if gap.state else None,
            )
            for gap in result.scoped_gaps
        }
        return source, result.gap_refs, gaps, result.bounds.lower.is_empty()


@pytest.mark.parametrize("success", ["forward", "session"])
def test_api_to_db_holds_on_the_computed_routes_of_the_fabric(demo, success):
    graph = demo.graph
    request = replace(_api_to_db(), success=success)
    network = demo.network(request)
    verdict, gaps, assumptions = _answer(network, graph, request)
    assert (verdict, gaps) == ("holds", ()), (verdict, gaps)
    # a fixture run collects no routing table
    (computed,) = [text for text in assumptions if text.startswith("COMPUTED_ROUTES:")]
    assert CTX1 in computed


@pytest.mark.parametrize("success", ["forward", "session"])
def test_clients_to_vip_is_not_established(demo, success):
    graph = demo.graph
    request = replace(_clients_to_vip(), success=success)
    network = demo.network(request)
    verdict, gaps = _verdict(network, graph, request)
    # the office cores have no computed route to the data center
    assert verdict == "not-established", (verdict, gaps)


def test_api_to_db_starts_on_the_leaf_that_holds_the_api_subnet(demo):
    graph = demo.graph
    request = replace(_api_to_db(), success="forward")
    network = demo.network(request)
    source, gap_refs, gaps, _lower_empty = _forward_walk(network, graph, request)

    (entry,) = source.entries
    assert (entry.key.location, entry.key.context.vrf, entry.key.context.firewall_instance) == (
        f"gate:aci:{CTX1}",
        CTX1,
        LEAF,
    )
    fabric_state = f"routing:{CTX1}:ingress:{LEAF}/if/vlan111"
    assert any(node.key.location == fabric_state for node in source.nodes)
    # CTX1 spans 4 leafs, and no routing table of it is collected
    assert any("ambiguous-device" in reason for reason in network.unobserved(CTX1)), network.unobserved(CTX1)
    assert network.incomplete(CTX1) == network.unobserved(CTX1)
    assert not any(code == "MODEL_SCOPE_INCOMPLETE" for code, _, _, _ in gaps), sorted(map(str, gaps))
    assert "SOURCE_ATTACHMENT_UNKNOWN" not in gap_refs, gap_refs


def test_vienna_clients_with_their_source_context_are_attached(demo):
    from hst.impact.evaluate import Member, RequestSet, Service, member

    graph = demo.graph
    request = RequestSet(
        "vie01 users to webshop vip",
        _ivals("10.11.10.0/24"),
        "webshop-vip",
        (Member("vip", _ivals("10.1.30.10")),),
        member("vip"),
        Service(frozenset({6}), ((0, 443, 443),)),
        source_context="vrf:dev:vie01-core-01:corp",
    )
    network = demo.network(request)
    _source, gap_refs, gaps, _lower_empty = _forward_walk(network, graph, request)

    assert "SOURCE_ATTACHMENT_UNKNOWN" not in gap_refs, gap_refs
    assert not any(
        code == "MODEL_SCOPE_INCOMPLETE" and stage == "aci-contract" for code, _, stage, _ in gaps
    ), sorted(map(str, gaps))


def test_api_to_db_on_a_port_the_contract_does_not_list_is_proven_denied(demo):
    graph = demo.graph
    request = replace(_api_to_db(22), success="forward", header_constraints=FIRST_FRAGMENTS)
    network = demo.network(request)
    verdict, gaps = _verdict(network, graph, request)
    assert verdict == "does-not-hold", (verdict, gaps)


def test_api_to_db_session_has_each_forwarding_choice(demo):
    graph = demo.graph
    request = replace(_api_to_db(), header_constraints=FIRST_FRAGMENTS)
    network = demo.network(request)
    verdict, gaps = _verdict(network, graph, request)
    assert (verdict, "FORWARDING_CHOICES_INCOMPLETE" in gaps) == ("holds", False), (verdict, gaps)


def _web_to_api(port: int = 8080):
    from hst.impact.evaluate import Member, RequestSet, Service, member

    # fixtures/demo-enterprise/apps/webshop.yaml: the web tier to webshop-api-01
    return RequestSet(
        "webshop web to api",
        _ivals(*(f"10.1.10.{host}" for host in range(11, 16))),
        "api",
        (Member("webshop-api-01", _ivals("10.1.11.11")),),
        member("webshop-api-01"),
        Service(frozenset({6}), ((0, port, port),)),
        success="session",
    )


def test_web_to_api_is_redirected_to_virtual_system_1_of_the_vsx_gateway_of_dc1(demo):
    graph = demo.graph
    request = replace(_web_to_api(), success="forward")
    network = demo.network(request)
    source, gap_refs, gaps, _lower_empty = _forward_walk(network, graph, request)

    (vs1,) = [
        uid
        for uid in graph.labels["VrfInstance"]
        if graph.nodes[uid].props.get("name") == "vs:1"
        and [node.uid for node in graph.targets(uid, "OWNED_BY")] == ["dev:dc1-cpfw-01"]
    ]
    gate = next(node for node in source.nodes if node.key.location == f"gate:aci:{CTX1}")
    redirects = [edge for edge in gate.edges if edge.uid.startswith("aci:redirect:")]
    assert [edge.target.context.vrf for edge in redirects] == [vs1], (
        sorted(edge.uid for edge in gate.edges),
        sorted(map(str, gaps)),
    )
    assert "ACI_CONTRACT_FILTER_UNKNOWN" not in gap_refs, gap_refs


def test_web_to_api_on_a_port_the_contract_does_not_list_is_proven_denied(demo):
    graph = demo.graph
    request = replace(_web_to_api(22), success="forward", header_constraints=FIRST_FRAGMENTS)
    network = demo.network(request)
    verdict, gaps = _verdict(network, graph, request)
    assert verdict == "does-not-hold", (verdict, gaps)


@pytest.mark.xfail(strict=True, reason="the office cores have no route toward the data centers")
def test_the_office_clients_attach_to_the_active_hsrp_core_of_each_office(demo):
    from hst.analysis_model.network import _source_attachments

    request = replace(_clients_to_vip(), success="forward")
    network = demo.network(request)
    source, gap_refs, gaps, _lower_empty = _forward_walk(network, demo.graph, request)

    attached = _source_attachments(network, request, 4, demo.graph)
    if "SOURCE_ATTACHMENT_UNKNOWN" in gap_refs:
        pytest.fail(
            f"attached={attached!r}\nentries={[str(entry.key.location) for entry in source.entries]!r}\n"
            f"gaps={sorted(map(str, gaps))!r}"
        )
    assert sorted(attached) == [
        "vrf:dev:vie01-core-01:corp",
        "vrf:dev:waw01-core-01:corp",
        "vrf:dev:zrh01-core-01:corp",
    ]


def test_web_to_api_forward_holds_through_virtual_system_1(demo):
    from hst.analysis_model.compile import compile_model
    from hst.analysis_model.network import normalize_request_network
    from hst.assessment.symbolic_evaluation import member_packets
    from hst.impact.symbolic_walk import walk
    from hst.symbolic import HeaderSchema, SymbolicManager

    request = replace(_web_to_api(), success="forward")
    network = demo.network(request)
    verdict, gaps = _verdict(network, demo.graph, request)
    if verdict != "holds":
        (target,) = request.members
        source = normalize_request_network(network, demo.graph, request, "demo")[target.name]
        with SymbolicManager(HeaderSchema.ipv4()) as manager:
            packets = member_packets(manager, request, target)
            result = walk(compile_model(source, manager, packets.known_fields), packets, request_id="webshop")
            reasons = sorted(
                {
                    (gap.code, gap.state.location if gap.state else None, tuple(gap.reasons))
                    for gap in result.scoped_gaps
                    if gap.code == "MODEL_SCOPE_INCOMPLETE"
                }
            )
        contexts = sorted({str(gap[1]).split(":ingress:")[0].removeprefix("routing:") for gap in reasons})
        pytest.fail(
            f"verdict={verdict} gaps={gaps}\nreasons={reasons!r}\n"
            + "\n".join(f"incomplete {ctx}={network.incomplete(ctx)!r}" for ctx in contexts)
        )


def test_web_to_api_session_holds_through_virtual_system_1(demo):
    from hst.analysis_model.compile import compile_model
    from hst.analysis_model.network import normalize_request_network
    from hst.analysis_model.network_session import network_session_walk
    from hst.assessment.symbolic_evaluation import member_packets
    from hst.symbolic import HeaderSchema, SymbolicManager

    request = _web_to_api()
    network = demo.network(request)
    verdict, gaps = _verdict(network, demo.graph, request)
    if verdict != "holds":
        (target,) = request.members
        source = normalize_request_network(network, demo.graph, request, "demo")[target.name]
        with SymbolicManager(HeaderSchema.ipv4()) as manager:
            packets = member_packets(manager, request, target)
            session = network_session_walk(
                network,
                demo.graph,
                request,
                target,
                manager,
                compile_model(source, manager, packets.known_fields),
                packets,
                estate="demo",
                request_id="webshop",
                requires_state=True,
                mode="possible",
            )
            stops = sorted(
                {
                    (leg, reach.outcome, reach.state.location, reach.state.stage)
                    for leg, result in (("forward", session.forward), ("reply", session.reply))
                    for choice in result.by_choice
                    for reach in choice.terminal_reaches
                    if reach.outcome != "permit"
                }
            )
        pytest.fail(f"verdict={verdict} gaps={gaps}\n" + "\n".join(map(repr, stops)))

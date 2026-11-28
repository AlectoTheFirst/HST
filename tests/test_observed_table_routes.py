"""The static rows of a complete collected routing table are the static routes of a context whose
platform has no collected static route configuration (`rib.RibInput.observed_tables`)."""

from dataclasses import replace
from types import SimpleNamespace

import pytest
from tests.test_simul_rib import _rib

from hst.app import simul_read
from hst.assessment.failure_routing import transform_routing
from hst.assessment.symbolic_evaluation import table_route_contexts, table_routes_assumption
from hst.collectors.checkpoint_gateway import _route_rows
from hst.core.manifest import DeviceEntry
from hst.core.model import SectionOutcome, TableOutcome
from hst.impact.evaluate import GraphGates, Interface, Network
from hst.simul import rib

CTX = "firewall-vrf-context:vs1"
DEV = "dev:gw"


def _input(**changes):
    inp = rib.RibInput(
        contexts=[{"uid": CTX, "device_uid": DEV, "platform": "checkpoint-gaia", "observed_rib_afs": [4, 6]}],
        connected=[{"context_uid": CTX, "prefix": "10.1.250.0/28", "interface": "eth1"}],
        observed_rib={
            CTX: [
                _rib("0.0.0.0/0", "10.1.250.1", "static", interface="eth1"),
                _rib("10.1.250.0/28", None, "connected", interface="eth1"),
            ]
        },
        rib_coverage={CTX: "complete"},
        observed_tables=frozenset({CTX}),
    )
    return replace(inp, **changes)


def _routes(result):
    return sorted((r["prefix"], r["next_hop"], r["source"]) for r in result.rib)


def test_the_static_rows_of_a_complete_table_are_routes_with_no_gap():
    result = rib.compute(_input(), validate_observed=True)

    assert ("0.0.0.0/0", "10.1.250.1", rib.OBSERVED_TABLE) in _routes(result)
    assert not result.gaps and not result.model_errors
    assert {item["status"] for item in result.validation} == {rib.VALIDATED}


@pytest.mark.parametrize(
    "changes",
    [
        {"superseded_contexts": frozenset({CTX})},
        {"rib_coverage": {CTX: "partial"}},
        {"observed_tables": frozenset()},
    ],
)
def test_a_changed_context_or_an_incomplete_table_keeps_the_missing_configuration_gap(changes):
    result = rib.compute(_input(**changes))

    assert rib.OBSERVED_TABLE not in {r["source"] for r in result.rib}
    assert {gap["kind"] for gap in result.gaps} >= {rib.NOT_OBSERVED, rib.NOT_COLLECTED}


def test_a_table_that_does_not_cover_the_family_of_its_rows_supplies_no_route():
    inp = _input()
    inp.contexts = [{**inp.contexts[0], "observed_rib_afs": [6]}]

    assert rib.OBSERVED_TABLE not in {r["source"] for r in rib.compute(inp).rib}


def test_a_configured_static_route_of_the_context_comes_first():
    static = {"context_uid": CTX, "prefix": "0.0.0.0/0", "next_hop": "10.1.250.1", "interface": "eth1"}
    result = rib.compute(_input(static=[static]))

    assert [r["source"] for r in result.rib if r["prefix"] == "0.0.0.0/0"] == ["static"]


def test_an_input_that_a_change_derives_holds_no_observed_table():
    assert rib._replace(_input()).observed_tables == frozenset()
    iface = Interface(DEV, "if:eth1", "eth1", CTX)
    assert transform_routing(_input(), [iface], set(), {iface.uid}).observed_tables == frozenset()


def test_a_routing_overlay_computes_its_table_without_the_observed_rows():
    network = Network(_input(), (), GraphGates(None))
    changed = replace(network, routing=rib._replace(network.routing), baseline=network)

    assert table_route_contexts(network) == frozenset({CTX})
    assert table_route_contexts(changed) == frozenset()
    assert any(gap["kind"] == rib.NOT_OBSERVED for gap in changed.routes.gaps)


def test_the_assumption_names_the_contexts():
    assert table_routes_assumption({CTX}).startswith(f"TABLE_ROUTES: the static routes of {CTX} ")


def _session(routes_status: str):
    entry = DeviceEntry(
        source="gaia-gw",
        host="gw",
        outcome="collected",
        sections={"routes": SectionOutcome(status=routes_status)},
        tables={"rib": TableOutcome(status="complete")},
        device_uids=[DEV],
    )
    return SimpleNamespace(snapshot=SimpleNamespace(manifest=SimpleNamespace(devices=[entry])))


@pytest.mark.parametrize(("status", "families"), [("ok", [4, 6]), ("failed", [])])
def test_a_gaia_table_covers_both_families_when_its_route_reads_answered(status, families):
    assert simul_read._observed_rib_afs(_session(status), DEV, "checkpoint-gaia", "complete") == families


def test_the_gaia_route_of_an_interface_address_is_a_connected_route():
    rows = _route_rows(
        {
            "routes4": [
                {"dst": "10.1.250.0/28", "dev": "eth1", "protocol": "kernel", "scope": "link"},
                {"dst": "default", "gateway": "10.1.250.1", "dev": "eth1", "protocol": "static"},
            ]
        },
        CTX,
        DEV,
        "vs:1",
    )

    assert [(row["prefix"], row["protocol"]) for row in rows] == [
        ("10.1.250.0/28", "connected"),
        ("0.0.0.0/0", "static"),
    ]

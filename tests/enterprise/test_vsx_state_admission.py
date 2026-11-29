"""The session state of a VSX virtual system comes from the rulebases installed on that virtual
system (`analysis_model.network._state_admission`)."""

from types import MappingProxyType

import pytest
from tests.enterprise.test_network_compile import _graph

from hst.analysis_model.graph import GraphNode, GraphRelation
from hst.analysis_model.network import _state_admission
from hst.analysis_model.overlay import _rebuild
from hst.policy.ir import ExecutionContext

VS = "fw:vs1"
CHASSIS = "fw:chassis"
VRF = "vrf:vs1"
LAYER = "rb:layer"
VENDOR = {
    "global_state_policy": ["established=accept", "related=accept"],
    "state_policy_basis": "vendor-default",
}


def _inventory(layer: dict, enforcer: str = VS, installed: bool = True, context_uid: str = VRF):
    nodes = {
        uid: GraphNode(uid, frozenset({"FirewallInstance"}), MappingProxyType({})) for uid in (VS, CHASSIS)
    } | {LAYER: GraphNode(LAYER, frozenset({"FwRulebase"}), MappingProxyType(layer))}
    relation = GraphRelation(
        "enforces",
        "ENFORCES",
        enforcer,
        LAYER,
        MappingProxyType({"installed": installed, "context_uid": context_uid}),
    )
    return _rebuild(_graph(), nodes, [relation])


def _context():
    return ExecutionContext("estate", "cp:mgmt", "smc", VS, VRF, 4)


def test_a_virtual_system_admits_an_established_reply_by_its_installed_vendor_state_policy():
    assert _state_admission(_inventory(VENDOR), _context(), (LAYER,), "established") == "permit"


@pytest.mark.parametrize(
    ("layer", "changes"),
    [
        ({"global_state_policy": VENDOR["global_state_policy"]}, {}),
        (VENDOR, {"enforcer": CHASSIS}),
        (VENDOR, {"installed": False}),
        (VENDOR, {"context_uid": "vrf:other"}),
    ],
)
def test_a_virtual_system_without_its_own_installed_vendor_layer_has_no_state_admission(layer, changes):
    assert _state_admission(_inventory(layer, **changes), _context(), (LAYER,), "established") is None


def test_a_new_flow_has_no_state_admission():
    assert _state_admission(_inventory(VENDOR), _context(), (LAYER,), "new") is None

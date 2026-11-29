"""The routes of an SD-WAN forwarding boundary in the symbolic model.

The rules of `path.gates.sdwan` decide the candidate exits of a flow at the
boundary (`boundary_routes`). `GraphFacts` reads the facts of those rules from
the graph inventory, as `path.gates.sdwan.SessionFacts` reads them from the
pinned session. `RibTables` reads the Overlay Flow Control rows from the
routing input of the network.

`boundary_rows` turns the candidates into FIB rows of the context:

- A tunnel to another edge is a row with `sdwan_context`, the table of the far
  edge for the segment, and `sdwan_ingress`, the interface of the far edge
  that holds the far address of the tunnel.
- A static route, a BGP neighbor and a direct exit are rows with a next hop
  and an egress interface.
- A tunnel to a cloud gateway, a tunnel whose far edge has no table for the
  segment, and a boundary with no candidate are rows with `sdwan_unknown`.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from hst.path.gates.sdwan import boundary_routes

from .graph import GraphInventory, GraphNode

# The `source` of a FIB row that a forwarding boundary decides.
SDWAN_SOURCE = "sdwan-boundary"
# The location prefix of the node of a tunnel hop that a boundary decides.
SDWAN_HOP = "sdwan-hop:"


def _first(nodes: Sequence[GraphNode], label: str) -> GraphNode | None:
    return next((node for node in nodes if label in node.labels), None)


def _segment_table(node: GraphNode, segment_id: Any, segment_name: Any) -> bool:
    return node.props.get("table_id") == segment_id or node.props.get("name") == segment_name


class GraphFacts:
    """The facts of the forwarding boundaries of `path.gates.sdwan`, read from
    a graph inventory. Each method returns the rows of the query of the same
    name in `path.gates.sdwan.SessionFacts`."""

    def __init__(self, graph: GraphInventory) -> None:
        self.graph = graph

    def _devices_of_interface(self, interface_uid: str) -> tuple[GraphNode, ...]:
        return tuple(node for node in self.graph.targets(interface_uid, "ON") if "Device" in node.labels)

    def boundary(self, dev_uid: str, vrf_uid: str) -> dict[str, Any] | None:
        graph = self.graph
        device, vrf = graph.nodes.get(dev_uid), graph.nodes.get(vrf_uid)
        if device is None or vrf is None or "VrfInstance" not in vrf.labels:
            return None
        found = []
        for boundary in graph.targets(dev_uid, "HAS_BOUNDARY"):
            if "ForwardingBoundary" not in boundary.labels:
                continue
            for segment in graph.targets(boundary.uid, "IN"):
                if "SdwanSegment" not in segment.labels:
                    continue
                if not (
                    vrf.props.get("table_id") == segment.props.get("segment_id")
                    or vrf.props.get("name") == segment.props.get("name")
                ):
                    continue
                found.append((boundary, segment))
        if not found:
            return None
        boundary, segment = min(found, key=lambda item: item[0].uid)
        return {
            "boundary_uid": boundary.uid,
            "segment_uid": segment.uid,
            "segment_name": segment.props.get("name"),
            "segment_id": segment.props.get("segment_id"),
            "complete": boundary.props.get("candidate_set_complete"),
            "reason": boundary.props.get("unsupported_reason"),
            "policy_uids": sorted(
                node.uid
                for node in graph.sources(boundary.uid, "STEERS_VIA")
                if "SdwanBusinessPolicy" in node.labels
            ),
            "role": device.props.get("sdwan_role"),
        }

    def statics(self, boundary_uid: str, dev_uid: str) -> list[dict[str, Any]]:
        interfaces = {
            node.props.get("name"): node.uid
            for node in self.graph.sources(dev_uid, "ON")
            if "Interface" in node.labels
        }
        rows = []
        for route in self.graph.targets(boundary_uid, "HAS_ROUTE"):
            if "SdwanStaticRoute" not in route.labels:
                continue
            props = route.props
            rows.append(
                {
                    "uid": route.uid,
                    "cidr": props.get("cidr"),
                    "next_hop": props.get("next_hop"),
                    "interface": props.get("interface"),
                    "cost": props.get("cost"),
                    "preferred": props.get("preferred"),
                    "advertise": props.get("advertise"),
                    "description": props.get("description"),
                    "egress_uid": interfaces.get(props.get("interface")),
                }
            )
        return sorted(rows, key=lambda row: str(row["uid"]))

    def _far_devices(self, far: GraphNode) -> list[GraphNode]:
        """The devices whose interface holds the far address, else the devices
        whose WanLink holds it (an address after NAT)."""
        if "IpAddress" not in far.labels:
            return []
        holders = [
            device
            for interface in self.graph.sources(far.uid, "HAS_IP")
            if "Interface" in interface.labels
            for device in self._devices_of_interface(interface.uid)
        ]
        if holders:
            return holders
        return [
            device
            for link in self.graph.sources(far.uid, "HAS_IP")
            if "WanLink" in link.labels
            for device in self.graph.sources(link.uid, "HAS_LINK")
            if "Device" in device.labels
        ]

    def tunnels(self, dev_uid: str, segment_uid: str) -> list[dict[str, Any]]:
        graph = self.graph
        rows = []
        for tunnel in graph.sources(segment_uid, "CARRIES"):
            if "Tunnel" not in tunnel.labels:
                continue
            for wan in graph.targets(tunnel.uid, "ENDPOINT"):
                if "Interface" not in wan.labels or all(
                    device.uid != dev_uid for device in self._devices_of_interface(wan.uid)
                ):
                    continue
                far = next(iter(graph.targets(tunnel.uid, "TERMINATES_ON")), None)
                far_devices: list[GraphNode | None] = list(self._far_devices(far)) if far else []
                far_link = (
                    _first(graph.sources(far.uid, "HAS_IP"), "WanLink")
                    if far is not None and "IpAddress" in far.labels
                    else None
                )
                link = next(
                    (
                        holder
                        for address in graph.targets(wan.uid, "HAS_IP")
                        for holder in graph.sources(address.uid, "HAS_IP")
                        if "WanLink" in holder.labels
                    ),
                    None,
                )
                preferred = [
                    relation.props.get("application_class")
                    for target in ((link.uid,) if link is not None else ()) + (tunnel.uid,)
                    for relation in graph.incoming.get((target, "STEERS_VIA"), ())
                    if "SdwanBusinessPolicy" in graph.nodes[relation.start].labels
                ]
                for far_device in far_devices or [None]:
                    far_props = far.props if far is not None else {}
                    device_props = far_device.props if far_device is not None else {}
                    link_props = link.props if link is not None else {}
                    far_link_props = far_link.props if far_link is not None else {}
                    rows.append(
                        {
                            "uid": tunnel.uid,
                            "name": tunnel.props.get("name"),
                            "encap": tunnel.props.get("encap"),
                            "state": tunnel.props.get("state"),
                            "peer_type": tunnel.props.get("peer_type"),
                            "egress_uid": wan.uid,
                            "egress_name": wan.props.get("name"),
                            "far_uid": far.uid if far is not None else None,
                            "far_ip": far_props.get("ip"),
                            "far_name": far_props.get("name"),
                            "far_kind": "SdwanGateway"
                            if far is not None and "SdwanGateway" in far.labels
                            else "IpAddress"
                            if far is not None and "IpAddress" in far.labels
                            else None,
                            "far_dev": far_device.uid if far_device is not None else None,
                            "far_dev_name": device_props.get("hostname"),
                            "far_role": device_props.get("sdwan_role"),
                            "far_cluster": device_props.get("hub_cluster_name"),
                            "link_uid": link.uid if link is not None else None,
                            "link_kind": link_props.get("kind"),
                            "link_name": link_props.get("name"),
                            "link_mode": link_props.get("link_mode"),
                            "backup_only": link_props.get("backup_only"),
                            "hot_standby": link_props.get("hot_standby"),
                            "far_link_mode": far_link_props.get("link_mode"),
                            "far_backup_only": far_link_props.get("backup_only"),
                            "far_hot_standby": far_link_props.get("hot_standby"),
                            "preferred_for": preferred,
                        }
                    )
        return sorted(rows, key=lambda row: str(row["uid"]))

    def neighbors(self, dev_uid: str, vrf_uid: str) -> list[dict[str, Any]]:
        graph = self.graph
        connected = [
            {
                "if_uid": interface.uid,
                "if_name": interface.props.get("name"),
                "cidr": prefix.props.get("cidr"),
                "prefix_uid": prefix.uid,
            }
            for interface in graph.sources(dev_uid, "ON")
            if "Interface" in interface.labels
            and any(node.uid == vrf_uid for node in graph.targets(interface.uid, "IN_VRF"))
            for address in graph.targets(interface.uid, "HAS_IP")
            for prefix in graph.targets(address.uid, "IN")
            if "Prefix" in prefix.labels
        ]
        rows = []
        for process in graph.sources(vrf_uid, "IN_VRF"):
            if "RoutingProcess" not in process.labels:
                continue
            for session in graph.targets(process.uid, "HAS"):
                if "BgpSession" not in session.labels:
                    continue
                for peer in graph.targets(session.uid, "ENDPOINT"):
                    if "IpAddress" in peer.labels:
                        rows.append(
                            {
                                "uid": session.uid,
                                "peer_ip": peer.props.get("ip"),
                                "peer_asn": session.props.get("peer_asn"),
                                "connected": connected,
                            }
                        )
        return sorted(rows, key=lambda row: str(row["uid"]))

    def rules(self, dev_uid: str, segment_id: str, segment_name: Any) -> list[dict[str, Any]]:
        rules = [
            dict(rule.props)
            for policy in self.graph.targets(dev_uid, "ENFORCES")
            if "SdwanBusinessPolicy" in policy.labels
            for rule in self.graph.targets(policy.uid, "HAS_RULE")
            if "SdwanPolicyRule" in rule.labels
            and (rule.props.get("segment_id") == segment_id or rule.props.get("segment_name") == segment_name)
        ]
        return sorted(rules, key=lambda rule: int(rule.get("position") or 0))

    def _segment_tables(
        self, devs: Iterable[str], segment_id: str, segment_name: Any
    ) -> list[tuple[str, GraphNode]]:
        found: list[tuple[str, GraphNode]] = []
        for dev_uid in devs:
            device = self.graph.nodes.get(dev_uid)
            if device is None or device.props.get("platform") != "velocloud-edge":
                continue
            found.extend(
                (dev_uid, vrf)
                for vrf in self.graph.sources(dev_uid, "OWNED_BY")
                if "VrfInstance" in vrf.labels and _segment_table(vrf, segment_id, segment_name)
            )
        return sorted(found, key=lambda item: (item[0], item[1].uid))

    def far_prefixes(self, devs: list[str], segment_id: str, segment_name: Any) -> list[dict[str, Any]]:
        return [
            {"far_dev": dev_uid, "cidr": prefix.props.get("cidr"), "prefix_uid": prefix.uid}
            for dev_uid, vrf in self._segment_tables(devs, segment_id, segment_name)
            for prefix in self.graph.targets(vrf.uid, "ORIGINATES")
            if "Prefix" in prefix.labels
        ]

    def direct(self, dev_uid: str, segment_id: str) -> list[dict[str, Any]]:
        graph = self.graph
        by_interface: dict[tuple[str, str], dict[str, Any]] = {}
        for policy in graph.targets(dev_uid, "ENFORCES"):
            if "SdwanBusinessPolicy" not in policy.labels:
                continue
            for relation in graph.outgoing.get((policy.uid, "STEERS_VIA"), ()):
                link = graph.nodes.get(relation.end)
                if (
                    link is None
                    or "WanLink" not in link.labels
                    or relation.props.get("route_policy") != "direct"
                    or relation.props.get("segment_id") not in (None, segment_id)
                ):
                    continue
                for interface in graph.targets(link.uid, "ON"):
                    if "Interface" not in interface.labels:
                        continue
                    vrf = _first(graph.targets(interface.uid, "IN_VRF"), "VrfInstance")
                    row = by_interface.setdefault(
                        (interface.uid, link.uid),
                        {
                            "egress_uid": interface.uid,
                            "egress_name": interface.props.get("name"),
                            "next_hop": interface.props.get("next_hop"),
                            "egress_vrf": vrf.uid if vrf is not None else None,
                            "link_uid": link.uid,
                            "link_kind": link.props.get("kind"),
                            "link_name": link.props.get("name"),
                            "link_mode": link.props.get("link_mode"),
                            "backup_only": link.props.get("backup_only"),
                            "hot_standby": link.props.get("hot_standby"),
                            "direct_for": [],
                        },
                    )
                    row["direct_for"].append(relation.props.get("application_class"))
        return [by_interface[key] for key in sorted(by_interface)]

    def far_tables(self, devs: list[str], segment_id: str, segment_name: Any) -> list[dict[str, Any]]:
        return [
            {"far_dev": dev_uid, "vrf_uid": vrf.uid, "vrf_name": vrf.props.get("name")}
            for dev_uid, vrf in self._segment_tables(devs, segment_id, segment_name)
        ]


class RibTables:
    """The Overlay Flow Control rows of the routing input, read as
    `core.ribsource` reads the side store (`lpm`, `overlapping`). The rows of
    a table are the observed rows of its context."""

    def __init__(self, observed: Mapping[str, Sequence[Mapping[str, Any]]]) -> None:
        self.observed = observed

    def _rows(self, context_uid: str | None, af: int) -> list[tuple[Any, dict[str, Any]]]:
        rows = []
        for row in self.observed.get(str(context_uid), ()):
            try:
                network = ipaddress.ip_network(str(row.get("prefix")), strict=False)
            except ValueError:
                continue
            if network.version == af:
                rows.append((network, dict(row)))
        return rows

    def lpm(
        self, device_uid: str, context_uid: str | None, probe_ip: str, *, legacy_vrf: str | None = None
    ) -> list[dict[str, Any]]:
        address = ipaddress.ip_address(probe_ip)
        covering = [
            (network, row) for network, row in self._rows(context_uid, address.version) if address in network
        ]
        if not covering:
            return []
        longest = max(network.prefixlen for network, _row in covering)
        return [row for network, row in covering if network.prefixlen == longest]

    def overlapping(
        self,
        device_uid: str,
        context_uid: str | None,
        lo: bytes,
        hi: bytes,
        min_prefixlen: int,
        af: int,
        *,
        legacy_vrf: str | None = None,
    ) -> list[dict[str, Any]]:
        low, high = _decode(lo, af), _decode(hi, af)
        return [
            row
            for network, row in self._rows(context_uid, af)
            if network.prefixlen > min_prefixlen
            and int(network.network_address) <= high
            and low <= int(network.broadcast_address)
        ]


def _decode(value: bytes, af: int) -> int:
    """The address of the 16-byte encoding of `core.ipenc.addr_bytes`."""
    number = int.from_bytes(value, "big")
    return number & 0xFFFFFFFF if af == 4 else number


def _network(prefix: Any) -> Any:
    """The network of `prefix`, or None when it does not parse."""
    try:
        return ipaddress.ip_network(str(prefix), strict=False)
    except ValueError:
        return None


def _cidrs(parts: Sequence[tuple[int, int, int]]) -> list[str]:
    """The CIDR cover of the address intervals `parts`."""
    found: list[str] = []
    for af, low, high in parts:
        make = ipaddress.IPv4Address if af == 4 else ipaddress.IPv6Address
        found.extend(str(network) for network in ipaddress.summarize_address_range(make(low), make(high)))
    return found


def _far_entry(
    graph: GraphInventory, far_dev: str, far_uid: str | None, segment: Mapping[str, Any]
) -> tuple[str | None, str | None]:
    """The table of the far edge for the segment and the interface of the
    far edge that holds the far address of the tunnel."""
    tables = GraphFacts(graph).far_tables(
        [far_dev], str(segment.get("segment_id") or ""), segment.get("segment_name")
    )
    table = tables[0]["vrf_uid"] if len(tables) == 1 else None
    ingress = None
    if far_uid is not None:
        holders = [
            interface.uid
            for interface in graph.sources(far_uid, "HAS_IP")
            if "Interface" in interface.labels
            and any(device.uid == far_dev for device in graph.targets(interface.uid, "ON"))
        ]
        ingress = holders[0] if len(holders) == 1 else None
    return table, ingress


def boundary_rows(
    graph: GraphInventory,
    observed: Mapping[str, Sequence[Mapping[str, Any]]],
    context_uid: str,
    device_uid: str,
    destinations: Sequence[tuple[int, int, int]],
    *,
    sources: Sequence[tuple[int, int, int]] = (),
    port: int | None = None,
    proto: str | None = None,
    src_port: int | None = None,
    own: Sequence[Mapping[str, Any]] = (),
) -> list[dict[str, Any]] | None:
    """The FIB rows of `context_uid` toward `destinations` that the forwarding
    boundary of `device_uid` decides, or None when the device has no boundary
    in the context. `observed` holds the observed rows of each context.
    `sources`, `port`, `proto` and `src_port` are the flow that the business
    policy matches. A row holds the prefixes of `destinations`.

    `own` holds the rows of the table of the context. The longest of them that
    covers `destinations` competes with the boundary, as in the tracer
    (`path.trace._sdwan_candidates`). The boundary decides only when it has a
    candidate and its decided prefix is longer. Otherwise the result is no
    row, and the own rows route the destinations."""
    if not destinations:
        return []
    af = destinations[0][0]
    decided = boundary_routes(
        GraphFacts(graph),
        device_uid,
        context_uid,
        list(destinations),
        RibTables(observed),
        src_part=list(sources),
        port=port,
        proto=proto,
        src_port=src_port,
    )
    if decided is None:
        return None
    routes, info = decided
    own_lengths = [
        network.prefixlen
        for row in own
        if (network := _network(row.get("prefix"))) is not None
        and all(
            part[0] == network.version
            and int(network.network_address) <= part[1]
            and part[2] <= int(network.broadcast_address)
            for part in destinations
        )
    ]
    if own_lengths:
        overlay = _network(info.get("prefix"))
        if not (routes and overlay is not None and overlay.prefixlen > max(own_lengths)):
            return []
    segment = {"segment_id": info.get("segment_id"), "segment_name": info.get("segment_name")}
    base = {"context_uid": context_uid, "af": af, "source": SDWAN_SOURCE, "discard": None, "metric": 0}
    rows: list[dict[str, Any]] = []
    for prefix in _cidrs([part for part in destinations if part[0] == af]):
        prefixlen = ipaddress.ip_network(prefix).prefixlen
        common = {**base, "prefix": prefix, "prefixlen": prefixlen}
        if not routes:
            rows.append(
                {
                    **common,
                    "next_hop": None,
                    "interface": None,
                    "sdwan_unknown": info.get("why") or "no candidate",
                }
            )
        for route in routes:
            sdwan = route.get("sdwan") or {}
            if route["kind"] == "SDWAN_TUNNEL":
                table, ingress = (
                    _far_entry(graph, str(sdwan["far_dev"]), sdwan.get("far_uid"), segment)
                    if sdwan.get("far_dev") and sdwan.get("far_kind") != "SdwanGateway"
                    else (None, None)
                )
                if table is None:
                    name = sdwan.get("tunnel_name") or route.get("tunnel_uid")
                    rows.append(
                        {
                            **common,
                            "next_hop": None,
                            "interface": None,
                            "sdwan_unknown": f"the far end of tunnel {name} has no table for the segment",
                            "sdwan_tunnel": route.get("tunnel_uid"),
                        }
                    )
                    continue
                rows.append(
                    {
                        **common,
                        "next_hop": None,
                        "interface": None,
                        "sdwan_context": table,
                        "sdwan_ingress": ingress,
                        "sdwan_tunnel": route.get("tunnel_uid"),
                    }
                )
            else:
                rows.append(
                    {
                        **common,
                        "next_hop": route.get("next_hop"),
                        "interface": route.get("egress_name"),
                        "next_hop_context_uid": route.get("next_hop_vrf"),
                    }
                )
    return rows

"""Forwarded and externally observed flow normalization for EdgeWatch R9."""

from __future__ import annotations

import hashlib
import ipaddress
import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .config import PeerAlias
from .flow_intelligence import (
    DIRECTION_LABELS,
    address_family,
    aggregate_id_for,
    classify_transport,
    endpoint,
    is_internal_address,
    is_public_address,
    normalize_ip,
    service_for_port,
)

CommandRunner = Callable[[list[str], float], tuple[int, str, str]]


@dataclass(frozen=True)
class ConntrackFlow:
    protocol: str
    family: str
    state: str
    original_src: str
    original_dst: str
    original_sport: int
    original_dport: int
    reply_src: str
    reply_dst: str
    reply_sport: int
    reply_dport: int
    conntrack_id: str = ""
    zone: str = ""
    mark: str = ""


def _port(value: str) -> int:
    try:
        result = int(value)
    except (TypeError, ValueError):
        return 0
    return result if 0 <= result <= 65535 else 0


def parse_conntrack(text: str) -> list[ConntrackFlow]:
    """Parse conntrack-tools or /proc/net/nf_conntrack metadata.

    Only tuple metadata is accepted. Helper tokens, counters and labels are
    intentionally ignored unless they are needed for stable flow identity.
    """

    rows: list[ConntrackFlow] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        tokens = line.split()
        protocol = ""
        family = ""
        state = ""
        for index, token in enumerate(tokens[:8]):
            lower = token.lower()
            if lower in {"ipv4", "ipv6"}:
                family = "IPv6" if lower == "ipv6" else "IPv4"
            if lower in {"tcp", "udp", "sctp", "icmp", "icmpv6"}:
                protocol = lower
                if index + 2 < len(tokens) and tokens[index + 2].isalpha():
                    state = tokens[index + 2].upper()
                break
        if not protocol:
            continue
        tuples: list[dict[str, str]] = []
        current: dict[str, str] = {}
        metadata: dict[str, str] = {}
        for token in tokens:
            if "=" not in token:
                continue
            key, value = token.split("=", 1)
            key = key.strip("[]").lower()
            value = value.strip("[]")
            if key == "src" and current.get("src") and current.get("dst"):
                tuples.append(current)
                current = {}
            if key in {"src", "dst", "sport", "dport"} and len(tuples) < 2:
                current[key] = value
            elif key in {"id", "zone", "mark"}:
                metadata[key] = value
        if current:
            tuples.append(current)
        if len(tuples) < 2:
            continue
        original, reply = tuples[0], tuples[1]
        original_src = normalize_ip(original.get("src"))
        original_dst = normalize_ip(original.get("dst"))
        reply_src = normalize_ip(reply.get("src"))
        reply_dst = normalize_ip(reply.get("dst"))
        if not original_src or not original_dst or not reply_src or not reply_dst:
            continue
        if not family:
            family = address_family(original_src)
        rows.append(
            ConntrackFlow(
                protocol=protocol,
                family=family,
                state=state,
                original_src=original_src,
                original_dst=original_dst,
                original_sport=_port(original.get("sport", "0")),
                original_dport=_port(original.get("dport", "0")),
                reply_src=reply_src,
                reply_dst=reply_dst,
                reply_sport=_port(reply.get("sport", "0")),
                reply_dport=_port(reply.get("dport", "0")),
                conntrack_id=metadata.get("id", "")[:64],
                zone=metadata.get("zone", "")[:64],
                mark=metadata.get("mark", "")[:64],
            )
        )
    return rows


def conntrack_key(flow: ConntrackFlow) -> str:
    parts = [
        "conntrack",
        flow.family,
        flow.protocol,
        flow.zone,
        flow.conntrack_id,
        flow.original_src,
        str(flow.original_sport),
        flow.original_dst,
        str(flow.original_dport),
        flow.reply_src,
        str(flow.reply_sport),
        flow.reply_dst,
        str(flow.reply_dport),
    ]
    return "|".join(parts)


def conntrack_flow_id(flow: ConntrackFlow) -> str:
    return "flow_" + hashlib.sha256(conntrack_key(flow).encode("utf-8")).hexdigest()[:32]


class RouteResolver:
    def __init__(self, runner: CommandRunner) -> None:
        self.runner = runner
        self.cache: dict[tuple[str, str], dict[str, str]] = {}

    def lookup(self, destination: str, source: str = "") -> dict[str, str]:
        key = (normalize_ip(destination), normalize_ip(source))
        if key in self.cache:
            return dict(self.cache[key])
        args = ["ip", "-j", "route", "get", key[0]]
        if key[1]:
            args.extend(["from", key[1]])
        code, stdout, _stderr = self.runner(args, 3.0)
        result = {"interface": "", "gateway": "", "preferred_source": ""}
        if code == 0 and stdout:
            try:
                payload = json.loads(stdout)
                row = payload[0] if isinstance(payload, list) and payload else {}
                if isinstance(row, Mapping):
                    result = {
                        "interface": str(row.get("dev") or "")[:64],
                        "gateway": normalize_ip(row.get("gateway")),
                        "preferred_source": normalize_ip(row.get("prefsrc") or row.get("src")),
                    }
            except (ValueError, TypeError):
                pass
        self.cache[key] = dict(result)
        return result


def _alias_networks(aliases: Sequence[PeerAlias]) -> list[tuple[ipaddress._BaseNetwork, PeerAlias]]:
    rows: list[tuple[ipaddress._BaseNetwork, PeerAlias]] = []
    for alias in aliases:
        try:
            rows.append((ipaddress.ip_network(alias.allowed_ip, strict=False), alias))
        except ValueError:
            continue
    return rows


def device_for_address(
    address: str,
    *,
    aliases: Sequence[PeerAlias],
    interface: str = "",
    neighbor_rows: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    normalized = normalize_ip(address)
    try:
        parsed = ipaddress.ip_address(normalized)
    except ValueError:
        parsed = None
    for network, alias in _alias_networks(aliases):
        if parsed is not None and parsed in network:
            vpn_peer = alias.name if alias.scope in {"wireguard", "tailscale"} else ""
            return {
                "canonical_name": alias.name,
                "address": normalized,
                "addresses": [normalized],
                "mac_addresses": [],
                "identity_source": "user_defined_alias" if not vpn_peer else f"{alias.scope}_peer_configuration",
                "identity_confidence": "Confirmed",
                "identity_evidence": [f"Address matched configured alias {alias.name}"],
                "vpn_peer": vpn_peer,
                "interface": interface,
                "user_defined_override": True,
            }
    for row in neighbor_rows or []:
        if normalize_ip(row.get("dst")) != normalized:
            continue
        mac = str(row.get("lladdr") or "").lower()[:32]
        dev = str(row.get("dev") or interface)[:64]
        if mac:
            return {
                "canonical_name": normalized,
                "address": normalized,
                "addresses": [normalized],
                "mac_addresses": [mac],
                "identity_source": "neighbor_table",
                "identity_confidence": "Medium",
                "identity_evidence": ["Address and MAC were observed in the local neighbor table"],
                "vpn_peer": "",
                "interface": dev,
                "user_defined_override": False,
            }
    return {
        "canonical_name": normalized,
        "address": normalized,
        "addresses": [normalized] if normalized else [],
        "mac_addresses": [],
        "identity_source": "observed_source_address",
        "identity_confidence": "Unknown",
        "identity_evidence": ["Only the source address was available"],
        "vpn_peer": "",
        "interface": interface,
        "user_defined_override": False,
    }


def parse_neighbor_json(text: str) -> list[dict[str, Any]]:
    try:
        payload = json.loads(text or "[]")
    except (ValueError, TypeError):
        return []
    if not isinstance(payload, list):
        return []
    rows: list[dict[str, Any]] = []
    for item in payload:
        if not isinstance(item, Mapping):
            continue
        dst = normalize_ip(item.get("dst"))
        if not dst:
            continue
        rows.append(
            {
                "dst": dst,
                "dev": str(item.get("dev") or "")[:64],
                "lladdr": str(item.get("lladdr") or "")[:32],
                "state": str(item.get("state") or "")[:32],
            }
        )
    return rows


def _geo_location(geo: Mapping[str, Any] | None) -> dict[str, Any]:
    return {
        "city": (geo or {}).get("city") or "",
        "region": (geo or {}).get("region") or "",
        "country": (geo or {}).get("country") or "",
        "latitude": (geo or {}).get("latitude"),
        "longitude": (geo or {}).get("longitude"),
        "accuracy_radius_km": (geo or {}).get("accuracy_radius_km"),
    }


def forwarded_observation(
    flow: ConntrackFlow,
    *,
    now: int,
    local_addresses: set[str],
    aliases: Sequence[PeerAlias],
    route_resolver: RouteResolver,
    neighbor_rows: Sequence[Mapping[str, Any]] | None = None,
    service_labels: Mapping[int, str] | None = None,
    geo: Mapping[str, Any] | None = None,
    dns_evidence: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any] | None:
    """Normalize a conntrack row when it represents transit rather than a host socket."""

    original_src_local = flow.original_src in local_addresses
    original_dst_local = flow.original_dst in local_addresses
    reply_src_local = flow.reply_src in local_addresses
    if original_src_local:
        # Locally originated socket. The host-socket source is authoritative.
        return None

    outbound_forwarded = is_internal_address(flow.original_src) and not original_src_local and is_public_address(flow.original_dst)
    inbound_forwarded = is_public_address(flow.original_src) and original_dst_local and is_internal_address(flow.reply_src) and not reply_src_local

    if outbound_forwarded:
        direction_key = "outbound_forwarded"
        source_address = flow.original_src
        destination_address = flow.original_dst
        destination_port = flow.original_dport
        path_to_source = route_resolver.lookup(source_address)
        path_to_destination = route_resolver.lookup(destination_address, source=source_address)
        ingress = path_to_source.get("interface", "")
        egress = path_to_destination.get("interface", "")
        origin_evidence = ["Conntrack original tuple begins with a non-local internal source address"]
        direction_evidence = ["Original destination is public and original source is internal"]
        origin_confidence = "High"
        direction_confidence = "High"
    elif inbound_forwarded:
        direction_key = "inbound_forwarded"
        source_address = flow.original_src
        destination_address = flow.reply_src
        destination_port = flow.reply_sport
        path_to_source = route_resolver.lookup(source_address)
        path_to_destination = route_resolver.lookup(destination_address)
        ingress = path_to_source.get("interface", "")
        egress = path_to_destination.get("interface", "")
        origin_evidence = ["Conntrack NAT tuples show an inbound client translated to an internal destination"]
        direction_evidence = ["Original client is public and translated destination is internal"]
        origin_confidence = "High"
        direction_confidence = "High"
    else:
        if original_dst_local or reply_src_local:
            return None
        if not (is_public_address(flow.original_src) or is_internal_address(flow.original_src)):
            return None
        direction_key = "observed_transit"
        source_address = flow.original_src
        destination_address = flow.original_dst
        destination_port = flow.original_dport
        path_to_source = route_resolver.lookup(source_address)
        path_to_destination = route_resolver.lookup(destination_address, source=source_address)
        ingress = path_to_source.get("interface", "")
        egress = path_to_destination.get("interface", "")
        origin_evidence = ["Conntrack reported a non-local flow but its true endpoint role was ambiguous"]
        direction_evidence = ["Flow was observed in transit without sufficient NAT or routing evidence"]
        origin_confidence = "Low"
        direction_confidence = "Low"

    device = device_for_address(
        source_address,
        aliases=aliases,
        interface=ingress,
        neighbor_rows=neighbor_rows,
    )
    service = service_for_port(destination_port, service_labels)
    original_source = endpoint(flow.original_src, flow.original_sport)
    original_destination = endpoint(flow.original_dst, flow.original_dport)
    translated_source = endpoint(flow.reply_dst, flow.reply_dport)
    translated_destination = endpoint(flow.reply_src, flow.reply_sport)
    provider = str((geo or {}).get("organization") or "")
    service_family = "Microsoft infrastructure" if "microsoft" in provider.lower() else ""
    hostname_candidates = sorted(
        {
            str(item.get("hostname") or "").lower().rstrip(".")
            for item in dns_evidence or []
            if item.get("current") and item.get("hostname")
        }
    )
    activity = ""
    classification_confidence = "Unknown"
    classification_evidence: list[str] = []
    if service == "HTTPS":
        classification_evidence.append("Destination port matched HTTPS")
    if any(host.endswith("microsoftonline.com") or host == "login.microsoftonline.com" for host in hostname_candidates):
        service_family = "Microsoft identity platform"
        activity = "Likely OAuth or OIDC authentication traffic"
        classification_confidence = "High" if "microsoft" in provider.lower() else "Medium"
        classification_evidence.append("Destination matched a current configured Microsoft identity hostname DNS answer")
    elif service_family:
        classification_confidence = "Medium"
        classification_evidence.append("Destination ASN organization identifies Microsoft infrastructure")
    result: dict[str, Any] = {
        "model_version": "edgewatch.connection.v1",
        "flow_id": conntrack_flow_id(flow),
        "flow_key": conntrack_key(flow),
        "origin_type": "forwarded_client" if direction_key in {"outbound_forwarded", "inbound_forwarded"} else "origin_unknown",
        "origin_confidence": origin_confidence,
        "origin_evidence": origin_evidence,
        "address_family": flow.family,
        "protocol": flow.protocol,
        "direction": DIRECTION_LABELS[direction_key],
        "direction_key": direction_key,
        "direction_confidence": direction_confidence,
        "direction_evidence": direction_evidence,
        "local_endpoint": {},
        "remote_endpoint": endpoint(destination_address, destination_port),
        "local_addresses": [],
        "local_ports": [],
        "remote_addresses": [destination_address],
        "remote_ports": [destination_port],
        "original_source": original_source,
        "original_destination": original_destination,
        "translated_source": translated_source,
        "translated_destination": translated_destination,
        "ingress_interface": ingress,
        "egress_interface": egress,
        "tunnel_or_vpn_peer": device.get("vpn_peer") or "",
        "vlan": "",
        "processes": [],
        "process_details": {},
        "services": [service],
        "systemd_units": [],
        "containers": [],
        "devices": [device],
        "origin_device": device,
        "remote_service": service,
        "first_observed": now,
        "last_observed": now,
        "active": True,
        "sample_count": 1,
        "telemetry_source": "conntrack",
        "attribution_failure_reason": "",
        "provider": provider,
        "asn": (geo or {}).get("asn"),
        "service_family": service_family,
        "activity_classification": activity,
        "classification_confidence": classification_confidence,
        "classification_evidence": classification_evidence,
        "infrastructure_location": _geo_location(geo),
        "client_location": {},
        "hostname_candidates": hostname_candidates,
        "dns_evidence": list(dns_evidence or []),
        "conntrack_id": flow.conntrack_id,
        "conntrack_state": flow.state,
        "nat_observed": (
            flow.original_src != flow.reply_dst
            or flow.original_dst != flow.reply_src
            or flow.original_sport != flow.reply_dport
            or flow.original_dport != flow.reply_sport
        ),
        "application_process_available": False,
        "application_process_limitation": "Unavailable because the process runs on another device",
    }
    classify_transport(result, flow.protocol, destination_port)
    result["aggregate_id"] = aggregate_id_for(result)
    return result


def observed_network_flow(
    payload: Mapping[str, Any],
    *,
    now: int,
    source_name: str,
) -> dict[str, Any]:
    """Normalize a future external telemetry adapter payload."""

    protocol = str(payload.get("protocol") or "tcp").lower()[:16]
    source_address = normalize_ip(payload.get("source_address"))
    destination_address = normalize_ip(payload.get("destination_address"))
    source_port = _port(str(payload.get("source_port") or 0))
    destination_port = _port(str(payload.get("destination_port") or 0))
    canonical = "|".join(
        [source_name[:80], protocol, source_address, str(source_port), destination_address, str(destination_port), str(payload.get("external_flow_id") or "")]
    )
    result = {
        "model_version": "edgewatch.connection.v1",
        "flow_id": "flow_" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32],
        "flow_key": "observed|" + canonical,
        "origin_type": "observed_network_flow",
        "origin_confidence": "High" if payload.get("external_flow_id") else "Medium",
        "origin_evidence": [f"Flow was reported by telemetry source {source_name[:80]}"],
        "address_family": address_family(destination_address),
        "protocol": protocol,
        "direction": DIRECTION_LABELS["observed_transit"],
        "direction_key": "observed_transit",
        "direction_confidence": "Medium",
        "direction_evidence": ["Direction was supplied by an external network telemetry source"],
        "original_source": endpoint(source_address, source_port),
        "original_destination": endpoint(destination_address, destination_port),
        "remote_endpoint": endpoint(destination_address, destination_port),
        "remote_addresses": [destination_address],
        "remote_ports": [destination_port],
        "processes": [],
        "process_details": {},
        "services": [service_for_port(destination_port)],
        "systemd_units": [],
        "containers": [],
        "devices": [],
        "origin_device": {},
        "remote_service": service_for_port(destination_port),
        "first_observed": now,
        "last_observed": now,
        "active": True,
        "sample_count": 1,
        "telemetry_source": source_name[:80],
        "attribution_failure_reason": "",
        "application_process_available": False,
        "application_process_limitation": "No endpoint process telemetry was supplied",
    }
    result["aggregate_id"] = aggregate_id_for(result)
    return result

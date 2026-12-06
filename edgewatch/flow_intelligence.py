"""Normalized connection intelligence for EdgeWatch 0.6.1 R9.

The module consumes only connection metadata. It never reads process command
lines, environment variables, memory, packet payloads, HTTP bodies, cookies,
authorization headers, or URL query strings.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import pwd
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any

from .parsers import SocketFlow

ORIGIN_TYPES = {
    "local_process",
    "forwarded_client",
    "reverse_proxy_client",
    "container_or_namespace",
    "observed_network_flow",
    "origin_unknown",
}

DIRECTION_LABELS = {
    "outbound_node": "Outbound from the EdgeWatch node",
    "inbound_node": "Inbound to the EdgeWatch node",
    "outbound_forwarded": "Outbound from internal device through EdgeWatch",
    "inbound_forwarded": "Inbound through EdgeWatch to internal device",
    "local_internal": "Local or internal",
    "observed_transit": "Observed transit traffic",
    "unknown": "Direction unknown",
}

CONFIDENCE_LEVELS = {"Confirmed", "High", "Medium", "Low", "Unknown"}

PROXY_PROCESSES = {
    "caddy",
    "oauth2-proxy",
    "nginx",
    "haproxy",
    "squid",
    "envoy",
    "traefik",
}

DEFAULT_SERVICE_PORT_NAMES = {
    20: "FTP data",
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    143: "IMAP",
    443: "HTTPS",
    465: "SMTPS",
    587: "SMTP submission",
    853: "DNS over TLS",
    993: "IMAPS",
    995: "POP3S",
    3128: "HTTP proxy",
    32400: "Plex",
    51820: "WireGuard",
}

_SYSTEMD_UNIT_RE = re.compile(r"(?:^|/)([^/]+\.(?:service|scope|slice))(?=/|$)")
_DOCKER_RE = re.compile(r"(?:^|/)(?:docker[-/])([0-9a-f]{12,64})(?:\.scope)?(?:/|$)", re.I)
_PODMAN_RE = re.compile(r"(?:^|/)(?:libpod[-/])([0-9a-f]{12,64})(?:\.scope)?(?:/|$)", re.I)
_KUBE_RE = re.compile(r"(?:^|/)(kubepods[^/]*)", re.I)
_SAFE_NAME = re.compile(r"[^A-Za-z0-9_.:@+-]")


class ProcessAttributionError(RuntimeError):
    """Raised when ownership metadata cannot be safely established."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(detail or reason)
        self.reason = reason
        self.detail = detail[:240]


def normalize_ip(value: object) -> str:
    candidate = str(value or "").strip().strip("[]").split("%", 1)[0]
    if candidate.lower().startswith("::ffff:"):
        candidate = candidate[7:]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return candidate


def address_family(value: object) -> str:
    try:
        return "IPv6" if ipaddress.ip_address(normalize_ip(value)).version == 6 else "IPv4"
    except ValueError:
        return "Unknown"


def is_internal_address(value: object) -> bool:
    try:
        address = ipaddress.ip_address(normalize_ip(value))
    except ValueError:
        return False
    return bool(
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_reserved
        or (address.version == 4 and address in ipaddress.ip_network("100.64.0.0/10"))
    )


def is_public_address(value: object) -> bool:
    try:
        return ipaddress.ip_address(normalize_ip(value)).is_global
    except ValueError:
        return False


def endpoint(address: object, port: object) -> dict[str, Any]:
    normalized = normalize_ip(address)
    try:
        normalized_port = int(port)
    except (TypeError, ValueError):
        normalized_port = 0
    return {
        "address": normalized,
        "port": normalized_port,
        "display": f"[{normalized}]:{normalized_port}" if ":" in normalized else f"{normalized}:{normalized_port}",
    }


def service_for_port(port: int, labels: Mapping[int, str] | None = None) -> str:
    names = dict(DEFAULT_SERVICE_PORT_NAMES)
    if labels:
        names.update({int(key): str(value) for key, value in labels.items()})
    return names.get(int(port or 0), f"Port {int(port or 0)}" if port else "Unknown service")


def systemd_unit_from_cgroup(cgroup: str) -> str:
    matches = _SYSTEMD_UNIT_RE.findall(str(cgroup or ""))
    if not matches:
        return ""
    services = [item for item in matches if item.endswith(".service")]
    return (services[-1] if services else matches[-1])[:240]


def container_from_cgroup(cgroup: str) -> dict[str, str]:
    value = str(cgroup or "")
    match = _DOCKER_RE.search(value)
    if match:
        container_id = match.group(1).lower()
        return {"runtime": "docker", "id": container_id, "name": ""}
    match = _PODMAN_RE.search(value)
    if match:
        container_id = match.group(1).lower()
        return {"runtime": "podman", "id": container_id, "name": ""}
    match = _KUBE_RE.search(value)
    if match:
        return {"runtime": "kubernetes", "id": "", "name": match.group(1)[:160]}
    return {"runtime": "", "id": "", "name": ""}


def _read_first(path: Path, limit: int = 16384) -> str:
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        return handle.read(limit)


def _process_start_time(stat_text: str) -> int:
    closing = stat_text.rfind(")")
    if closing < 0:
        raise ProcessAttributionError("parser_failure", "Malformed proc stat record")
    fields = stat_text[closing + 2 :].split()
    if len(fields) <= 19:
        raise ProcessAttributionError("parser_failure", "Incomplete proc stat record")
    try:
        return int(fields[19])
    except ValueError as exc:
        raise ProcessAttributionError("parser_failure", "Invalid process start time") from exc


def _status_uid(status_text: str) -> int | None:
    for line in status_text.splitlines():
        if line.startswith("Uid:"):
            fields = line.split()
            if len(fields) > 1 and fields[1].isdigit():
                return int(fields[1])
    return None


def _cgroup_path(cgroup_text: str) -> str:
    candidates: list[str] = []
    for line in cgroup_text.splitlines():
        parts = line.split(":", 2)
        if len(parts) == 3 and parts[2].startswith("/"):
            candidates.append(parts[2])
    if not candidates:
        return ""
    return sorted(candidates, key=lambda item: (".service" not in item, -len(item)))[0][:512]


def _socket_fd(proc_dir: Path, expected_inode: int | None) -> int | None:
    if not expected_inode:
        return None
    fd_dir = proc_dir / "fd"
    try:
        entries = list(fd_dir.iterdir())[:4096]
    except (FileNotFoundError, PermissionError, OSError) as exc:
        raise ProcessAttributionError("permission_denied", str(exc)) from exc
    target = f"socket:[{expected_inode}]"
    for entry in entries:
        try:
            if os.readlink(entry) == target and entry.name.isdigit():
                return int(entry.name)
        except (FileNotFoundError, PermissionError, OSError):
            continue
    raise ProcessAttributionError("inode_not_found", "Socket inode was not owned by the expected process")


def read_process_metadata(
    pid: int,
    *,
    expected_inode: int | None = None,
    expected_start_time: int | None = None,
    proc_root: Path = Path("/proc"),
) -> dict[str, Any]:
    """Read only allowlisted, non-secret process ownership metadata."""

    if not isinstance(pid, int) or pid <= 0 or pid > 4_194_304:
        raise ProcessAttributionError("parser_failure", "PID is outside the supported range")
    proc_dir = proc_root / str(pid)
    try:
        stat_text = _read_first(proc_dir / "stat")
        start_time = _process_start_time(stat_text)
        if expected_start_time is not None and start_time != expected_start_time:
            raise ProcessAttributionError("pid_reused", "Process start time no longer matches")
        status_text = _read_first(proc_dir / "status")
        uid = _status_uid(status_text)
        cgroup = _cgroup_path(_read_first(proc_dir / "cgroup"))
        try:
            executable = Path(os.readlink(proc_dir / "exe")).name[:160]
        except (FileNotFoundError, PermissionError, OSError):
            executable = ""
        try:
            netns_inode = int((proc_dir / "ns" / "net").stat().st_ino)
            netns = f"netns:{netns_inode}"
        except (FileNotFoundError, PermissionError, OSError):
            netns = ""
        fd = _socket_fd(proc_dir, expected_inode) if expected_inode else None
    except FileNotFoundError as exc:
        raise ProcessAttributionError("process_exited", str(exc)) from exc
    except PermissionError as exc:
        raise ProcessAttributionError("permission_denied", str(exc)) from exc
    except OSError as exc:
        raise ProcessAttributionError("unknown", str(exc)) from exc

    username = ""
    if uid is not None:
        try:
            username = pwd.getpwuid(uid).pw_name[:160]
        except KeyError:
            username = ""
    container = container_from_cgroup(cgroup)
    return {
        "pid": pid,
        "process_start_time": start_time,
        "uid": uid,
        "username": username,
        "executable": executable,
        "cgroup": cgroup,
        "systemd_unit": systemd_unit_from_cgroup(cgroup),
        "fd": fd,
        "netns": netns,
        "container_runtime": container["runtime"],
        "container_id": container["id"],
        "container_name": container["name"],
    }


def enrich_socket_flow(flow: SocketFlow, *, proc_root: Path = Path("/proc")) -> tuple[SocketFlow, str]:
    """Enrich a parsed socket flow and return an attribution failure reason."""

    if flow.pid is None:
        return flow, "inode_not_found" if flow.inode else "unknown"
    try:
        metadata = read_process_metadata(
            flow.pid,
            expected_inode=flow.inode,
            expected_start_time=flow.process_start_time,
            proc_root=proc_root,
        )
    except ProcessAttributionError as exc:
        return flow, exc.reason
    return (
        replace(
            flow,
            fd=flow.fd if flow.fd is not None else metadata.get("fd"),
            uid=flow.uid if flow.uid is not None else metadata.get("uid"),
            cgroup=flow.cgroup or str(metadata.get("cgroup") or ""),
            netns=flow.netns or str(metadata.get("netns") or ""),
            process_start_time=metadata.get("process_start_time"),
            username=str(metadata.get("username") or ""),
            executable=str(metadata.get("executable") or ""),
            systemd_unit=flow.systemd_unit or str(metadata.get("systemd_unit") or ""),
            container_runtime=flow.container_runtime or str(metadata.get("container_runtime") or ""),
            container_id=flow.container_id or str(metadata.get("container_id") or ""),
            container_name=flow.container_name or str(metadata.get("container_name") or ""),
        ),
        "",
    )


def stable_socket_key(flow: SocketFlow, *, first_observed: int = 0) -> str:
    local = endpoint(flow.local_host, flow.local_port)
    remote = endpoint(flow.remote_host, flow.remote_port)
    namespace = flow.netns or "host-default"
    identity: list[str] = [
        "socket",
        namespace,
        flow.protocol.lower(),
        local["address"],
        str(local["port"]),
        remote["address"],
        str(remote["port"]),
    ]
    if flow.socket_cookie:
        identity.extend(["cookie", flow.socket_cookie.lower()])
    elif flow.inode:
        identity.extend(["inode", str(flow.inode)])
    elif flow.pid and flow.process_start_time:
        identity.extend(["process", str(flow.pid), str(flow.process_start_time)])
    elif first_observed:
        identity.extend(["first", str(first_observed)])
    return "|".join(identity)


def flow_id_from_key(key: str) -> str:
    return "flow_" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]


def aggregate_id_for(observation: Mapping[str, Any]) -> str:
    device = observation.get("origin_device") or {}
    process = observation.get("process_details") or {}
    container = observation.get("container") or {}
    remote = observation.get("remote_endpoint") or {}
    parts = [
        str(observation.get("origin_type") or "origin_unknown"),
        str(device.get("canonical_name") or device.get("address") or ""),
        str(process.get("systemd_unit") or process.get("name") or ""),
        str(container.get("id") or container.get("name") or ""),
        str(remote.get("address") or ""),
        str(observation.get("service_family") or observation.get("remote_service") or ""),
    ]
    return "agg_" + hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:24]


def _direction_for_socket(flow: SocketFlow, listener_ports: set[int], local_addresses: set[str]) -> tuple[str, str, list[str]]:
    local_ip = normalize_ip(flow.local_host)
    remote_ip = normalize_ip(flow.remote_host)
    evidence: list[str] = []
    if flow.local_port in listener_ports:
        evidence.append(f"Local port {flow.local_port} is an observed listening service")
        return "inbound_node", "High", evidence
    if local_ip in local_addresses and remote_ip not in local_addresses:
        evidence.append("Local endpoint address belongs to the EdgeWatch node")
        evidence.append("The local endpoint is not an observed listening port")
        return "outbound_node", "High", evidence
    if is_internal_address(local_ip) and is_internal_address(remote_ip):
        evidence.append("Both endpoints are local or internal addresses")
        return "local_internal", "Medium", evidence
    evidence.append("Available endpoint and listener evidence was insufficient")
    return "unknown", "Unknown", evidence


def classify_transport(result: dict[str, Any], protocol: str, port: int, process: str = "") -> None:
    """Describe an observed service endpoint without inferring authentication or intent."""
    transport = protocol.lower()
    if transport == "tcp" and port == 2223 and process == "haproxy":
        name = "Mars SSH forwarding"
        confidence = "High"
        evidence = "HAProxy owns this socket on the configured Mars SSH forwarding port."
    else:
        name = {
            ("tcp", 22): "SSH", ("tcp", 53): "DNS", ("udp", 53): "DNS",
            ("udp", 123): "NTP", ("udp", 51820): "WireGuard",
            ("tcp", 25): "SMTP", ("tcp", 465): "SMTP over TLS",
            ("tcp", 587): "Mail submission",
        }.get((transport, port))
        if not name:
            return
        confidence = "Medium"
        evidence = f"The service endpoint uses {transport.upper()} port {port}. Protocol inferred from port."
        if name == "SSH" and process in {"sshd", "sshd-session", "ssh"}:
            evidence += " OpenSSH owns the socket."
            confidence = "High"
    result.update(remote_service=name, services=[name], activity_classification=f"{name} traffic",
                  classification_confidence=confidence, classification_evidence=[evidence],
                  service_family=name)


def _classification(
    *,
    flow: SocketFlow,
    service_name: str,
    geo: Mapping[str, Any] | None,
    dns_evidence: Sequence[Mapping[str, Any]] | None,
) -> dict[str, Any]:
    organization = str((geo or {}).get("organization") or "").strip()
    asn = (geo or {}).get("asn")
    candidates = sorted(
        {
            str(item.get("hostname") or "").lower().rstrip(".")
            for item in (dns_evidence or [])
            if item.get("current") and item.get("hostname")
        }
    )
    service_family = ""
    activity = ""
    confidence = "Unknown"
    evidence: list[str] = []
    microsoft_identity_hosts = {
        "login.microsoftonline.com",
        "login.microsoft.com",
        "sts.windows.net",
        "graph.microsoft.com",
    }
    identity_match = any(
        host in microsoft_identity_hosts
        or host.endswith(".login.microsoftonline.com")
        or host.endswith(".microsoftonline.com")
        for host in candidates
    )
    if identity_match:
        service_family = "Microsoft identity platform"
        activity = "Likely OAuth or OIDC authentication traffic"
        confidence = "High" if "microsoft" in organization.lower() else "Medium"
        evidence.append("Destination matched a current configured Microsoft identity hostname DNS answer")
        if "microsoft" in organization.lower():
            evidence.append("Destination ASN organization is Microsoft-published infrastructure")
    elif "microsoft" in organization.lower():
        service_family = "Microsoft infrastructure"
        confidence = "Medium"
        evidence.append("Destination ASN organization identifies Microsoft infrastructure")
    if service_name == "HTTPS":
        evidence.append("Remote port matched HTTPS")
        if not activity and service_family:
            activity = "HTTPS request to identified infrastructure"
    return {
        "provider": organization,
        "asn": asn,
        "service_family": service_family,
        "activity_classification": activity,
        "classification_confidence": confidence,
        "classification_evidence": evidence,
        "hostname_candidates": candidates,
    }


def socket_observation(
    flow: SocketFlow,
    *,
    now: int,
    listener_ports: set[int],
    local_addresses: set[str],
    host_netns: str = "",
    service_labels: Mapping[int, str] | None = None,
    geo: Mapping[str, Any] | None = None,
    dns_evidence: Sequence[Mapping[str, Any]] | None = None,
    attribution_failure_reason: str = "",
) -> dict[str, Any]:
    local = endpoint(flow.local_host, flow.local_port)
    remote = endpoint(flow.remote_host, flow.remote_port)
    direction_key, direction_confidence, direction_evidence = _direction_for_socket(
        flow, listener_ports, local_addresses
    )
    service_port = flow.local_port if direction_key == "inbound_node" else flow.remote_port
    remote_service = service_for_port(service_port, service_labels)
    container = {
        "runtime": flow.container_runtime,
        "id": flow.container_id,
        "name": flow.container_name,
        "network_namespace": flow.netns,
    }
    stronger_container = bool(
        flow.container_runtime
        or flow.container_id
        or (flow.netns and host_netns and flow.netns != host_netns)
    )
    process_known = bool(flow.process or flow.pid or flow.systemd_unit)
    if stronger_container:
        origin_type = "container_or_namespace"
        origin_confidence = "High" if flow.container_id else "Medium"
        origin_evidence = ["Socket belongs to a non-default network namespace or container cgroup"]
    elif flow.process in PROXY_PROCESSES and direction_key == "inbound_node":
        origin_type = "reverse_proxy_client"
        origin_confidence = "High" if flow.pid and (flow.inode or flow.socket_cookie) else "Medium"
        origin_evidence = [
            "Inbound socket is owned by a recognized proxy process running on the EdgeWatch node",
            "The remote endpoint is presented as the original client side of the proxy relationship",
        ]
    elif process_known:
        origin_type = "local_process"
        origin_confidence = "High" if flow.pid and (flow.inode or flow.socket_cookie) else "Medium"
        origin_evidence = ["Socket ownership maps to a process running on the EdgeWatch node"]
    else:
        origin_type = "origin_unknown"
        origin_confidence = "Unknown"
        origin_evidence = ["The socket was observed but process ownership could not be established"]
    if flow.cgroup:
        origin_evidence.append("Socket cgroup metadata was available")
    if flow.systemd_unit:
        origin_evidence.append(f"Socket cgroup mapped to {flow.systemd_unit}")
    key = stable_socket_key(flow, first_observed=now)
    process_details = {
        "name": flow.process or "",
        "pid": flow.pid,
        "process_start_time": flow.process_start_time,
        "uid": flow.uid,
        "username": flow.username,
        "executable": flow.executable,
        "cgroup": flow.cgroup,
        "systemd_unit": flow.systemd_unit,
        "socket_inode": flow.inode,
        "socket_cookie": flow.socket_cookie,
        "file_descriptor": flow.fd,
        "network_namespace": flow.netns,
    }
    result: dict[str, Any] = {
        "model_version": "edgewatch.connection.v1",
        "flow_id": flow_id_from_key(key),
        "flow_key": key,
        "origin_type": origin_type,
        "origin_confidence": origin_confidence,
        "origin_evidence": origin_evidence,
        "address_family": address_family(remote["address"]),
        "protocol": flow.protocol.lower(),
        "direction": DIRECTION_LABELS[direction_key],
        "direction_key": direction_key,
        "direction_confidence": direction_confidence,
        "direction_evidence": direction_evidence,
        "local_endpoint": local,
        "remote_endpoint": remote,
        "local_addresses": [local["address"]],
        "local_ports": [local["port"]],
        "remote_addresses": [remote["address"]],
        "remote_ports": [remote["port"]],
        "processes": [flow.process] if flow.process else [],
        "process_details": process_details,
        "services": [remote_service],
        "systemd_units": [flow.systemd_unit] if flow.systemd_unit else [],
        "containers": [container] if stronger_container else [],
        "container": container if stronger_container else {},
        "origin_device": {},
        "ingress_interface": "",
        "egress_interface": "",
        "tunnel_or_vpn_peer": "",
        "vlan": "",
        "remote_service": remote_service,
        "first_observed": now,
        "last_observed": now,
        "active": True,
        "sample_count": 1,
        "telemetry_source": "host_socket",
        "attribution_failure_reason": attribution_failure_reason,
        "infrastructure_location": {} if direction_key == "inbound_node" else {
            "city": (geo or {}).get("city") or "",
            "region": (geo or {}).get("region") or "",
            "country": (geo or {}).get("country") or "",
            "latitude": (geo or {}).get("latitude"),
            "longitude": (geo or {}).get("longitude"),
            "accuracy_radius_km": (geo or {}).get("accuracy_radius_km"),
        },
        "client_location": {
            "city": (geo or {}).get("city") or "",
            "region": (geo or {}).get("region") or "",
            "country": (geo or {}).get("country") or "",
            "latitude": (geo or {}).get("latitude"),
            "longitude": (geo or {}).get("longitude"),
            "accuracy_radius_km": (geo or {}).get("accuracy_radius_km"),
        } if direction_key == "inbound_node" else {},
        "dns_evidence": list(dns_evidence or []),
    }
    result.update(_classification(flow=flow, service_name=remote_service, geo=geo, dns_evidence=dns_evidence))
    if flow.process in PROXY_PROCESSES:
        if direction_key == "outbound_node":
            result["proxy_role"] = "upstream"
            result["activity_classification"] = result.get("activity_classification") or "Reverse-proxy upstream connection"
            if result.get("classification_confidence") == "Unknown":
                result["classification_confidence"] = "Medium"
                result["classification_evidence"].append("Socket is owned by a recognized proxy process")
        elif direction_key == "inbound_node":
            result["proxy_role"] = "client_side"
            result["activity_classification"] = "Inbound client connection to a local reverse proxy"
            result["classification_confidence"] = "High"
            result["classification_evidence"].append("Recognized proxy process owns the inbound listening socket")
    if direction_key in {"inbound_node", "outbound_node"}:
        classify_transport(result, flow.protocol, service_port, flow.process)
    result["aggregate_id"] = aggregate_id_for(result)
    return result


def sanitize_observation(value: Mapping[str, Any]) -> dict[str, Any]:
    """Round-trip through JSON and reject unexpected unserializable objects."""

    payload = json.loads(json.dumps(dict(value), separators=(",", ":"), ensure_ascii=False))
    if payload.get("origin_type") not in ORIGIN_TYPES:
        payload["origin_type"] = "origin_unknown"
    if payload.get("origin_confidence") not in CONFIDENCE_LEVELS:
        payload["origin_confidence"] = "Unknown"
    if payload.get("direction_confidence") not in CONFIDENCE_LEVELS:
        payload["direction_confidence"] = "Unknown"
    return payload


def host_network_namespace(proc_root: Path = Path("/proc")) -> str:
    try:
        return f"netns:{(proc_root / 'self' / 'ns' / 'net').stat().st_ino}"
    except OSError:
        return ""


def local_address_set(rows: Iterable[Mapping[str, Any]]) -> set[str]:
    result = {"127.0.0.1", "::1"}
    for row in rows:
        for item in row.get("addr_info", []) if isinstance(row.get("addr_info"), list) else []:
            if isinstance(item, Mapping) and item.get("local"):
                result.add(normalize_ip(item["local"]))
    return result


def safe_process_name(value: object) -> str:
    return _SAFE_NAME.sub("", str(value or ""))[:80]


def flow_to_dict(flow: SocketFlow) -> dict[str, Any]:
    return asdict(flow)


def flow_from_dict(payload: Mapping[str, Any]) -> SocketFlow:
    allowed = {field.name for field in SocketFlow.__dataclass_fields__.values()}
    values = {key: payload[key] for key in allowed if key in payload}
    return SocketFlow(**values)

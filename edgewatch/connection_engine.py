"""R9 collection coordinator for sockets, conntrack and flow lifecycle state."""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .attribution_client import AttributionClientError, apply_attribution, request_attribution
from .config import AppConfig
from .dns_evidence import DnsEvidenceResolver
from .flow_intelligence import (
    enrich_socket_flow,
    host_network_namespace,
    local_address_set,
    normalize_ip,
    socket_observation,
)
from .flow_sources import (
    RouteResolver,
    forwarded_observation,
    parse_conntrack,
    parse_neighbor_json,
)
from .flow_storage import FlowStorage
from .geoip import GeoIPResolver
from .parsers import SocketFlow, parse_ss_connections

LOG = logging.getLogger("edgewatch.connection_engine")
SAFE_OAUTH_KEYS = {
    "oidc_issuer_url",
    "login_url",
    "redeem_url",
    "validate_url",
    "profile_url",
    "oidc_jwks_url",
}
OAUTH_CONFIG_CANDIDATES = (
    Path("/etc/oauth2-proxy/oauth2-proxy.cfg"),
    Path("/etc/oauth2-proxy.cfg"),
    Path("/etc/oauth2-proxy/config.cfg"),
)


def _read_limited(path: Path, maximum: int = 1_048_576) -> str:
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        return handle.read(maximum)


def safe_identity_hostnames(config: AppConfig) -> tuple[str, ...]:
    hostnames: set[str] = set()
    provider = str(config.identity.provider or "").lower()
    if "microsoft" in provider or "entra" in provider:
        hostnames.add("login.microsoftonline.com")
        hostnames.add("graph.microsoft.com")
    for check in config.url_checks:
        try:
            hostname = urlsplit(check.url).hostname
        except ValueError:
            hostname = None
        if hostname and any(token in check.name.lower() for token in ("identity", "oauth", "oidc", "login", "auth")):
            hostnames.add(hostname.lower().rstrip("."))
    for path in OAUTH_CONFIG_CANDIDATES:
        try:
            text = _read_limited(path)
        except OSError:
            continue
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip().lstrip("-").replace("-", "_")
            if key not in SAFE_OAUTH_KEYS:
                continue
            candidate = value.strip().strip('"\'')
            try:
                parsed = urlsplit(candidate)
            except ValueError:
                continue
            if parsed.scheme == "https" and parsed.hostname:
                hostnames.add(parsed.hostname.lower().rstrip("."))
    return tuple(sorted(hostnames))


class ConnectionIntelligenceEngine:
    def __init__(
        self,
        config: AppConfig,
        storage: FlowStorage,
        geoip: GeoIPResolver,
        command_runner,
        *,
        attribution_socket: str | Path = "/run/edgewatch-attribution.sock",
    ) -> None:
        self.config = config
        self.storage = storage
        self.geoip = geoip
        self.command_runner = command_runner
        self.attribution_socket = Path(attribution_socket)
        self.dns = DnsEvidenceResolver(storage)
        self.host_netns = host_network_namespace()
        self.last_collection: dict[str, Any] = {}
        self.identity_hostnames = safe_identity_hostnames(config)

    def _local_addresses(self) -> tuple[set[str], bool]:
        code, stdout, _stderr = self.command_runner(["ip", "-j", "address", "show"], 4.0)
        if code != 0:
            return {"127.0.0.1", "::1"}, False
        try:
            payload = json.loads(stdout or "[]")
        except (ValueError, TypeError):
            return {"127.0.0.1", "::1"}, False
        rows = payload if isinstance(payload, list) else []
        return local_address_set(item for item in rows if isinstance(item, Mapping)), True

    def _socket_flows(self) -> tuple[list[SocketFlow], bool, dict[str, int]]:
        code, stdout, stderr = self.command_runner(
            ["ss", "-H", "-t", "-n", "-p", "-e", "state", "established"],
            5.0,
        )
        if code != 0:
            LOG.warning("Extended socket collection failed: %s", stderr[:240])
            return [], False, {"direct": 0, "helper": 0, "failed": 0}
        flows = parse_ss_connections(stdout)
        enriched: list[SocketFlow] = []
        failures: dict[int, str] = {}
        helper_candidates: list[tuple[int, SocketFlow]] = []
        direct_count = helper_count = failed_count = 0
        for _index, flow in enumerate(flows):
            if flow.pid is not None:
                candidate, reason = enrich_socket_flow(flow)
                if candidate.process or candidate.systemd_unit:
                    enriched.append(candidate)
                    failures[len(enriched) - 1] = reason
                    direct_count += 1
                    continue
            enriched.append(flow)
            helper_candidates.append((len(enriched) - 1, flow))
        if helper_candidates:
            try:
                results = request_attribution(
                    [flow for _index, flow in helper_candidates],
                    socket_path=self.attribution_socket,
                    timeout=8.0,
                )
                for (target_index, flow), result in zip(helper_candidates, results, strict=False):
                    attributed, reason = apply_attribution(flow, result)
                    enriched[target_index] = attributed
                    failures[target_index] = reason
                    if reason:
                        failed_count += 1
                    else:
                        helper_count += 1
            except AttributionClientError as exc:
                for target_index, _flow in helper_candidates:
                    failures[target_index] = exc.reason
                    failed_count += 1
        self._socket_failure_reasons = failures
        return enriched, True, {"direct": direct_count, "helper": helper_count, "failed": failed_count}

    def _conntrack_text(self) -> tuple[str, bool, str]:
        for path in (Path("/proc/net/nf_conntrack"), Path("/proc/net/ip_conntrack")):
            try:
                return _read_limited(path, 16_777_216), True, str(path)
            except OSError:
                continue
        code, stdout, stderr = self.command_runner(["conntrack", "-L", "-o", "extended"], 8.0)
        if code == 0:
            return stdout, True, "conntrack-tools"
        return "", False, (stderr[:160] or "conntrack unavailable")

    def _neighbor_rows(self) -> list[dict[str, Any]]:
        code, stdout, _stderr = self.command_runner(["ip", "-j", "neigh", "show"], 4.0)
        return parse_neighbor_json(stdout) if code == 0 else []

    def _dns_evidence_for(self, address: str, *, now: int) -> list[dict[str, Any]]:
        if not address:
            return []
        try:
            return self.dns.evidence_for_address(address, now=now)
        except Exception as exc:  # Optional DNS evidence must not block flow collection.
            LOG.warning("DNS evidence lookup failed for %s: %s", address, str(exc)[:160])
            return []

    def collect(self, snapshot: dict[str, object], *, now: int | None = None) -> dict[str, Any]:
        now = int(now or time.time())
        started = time.monotonic()
        local_addresses, address_ok = self._local_addresses()
        listeners = snapshot.get("security", {}).get("listeners", []) if isinstance(snapshot.get("security"), Mapping) else []
        listener_ports = {
            int(item.get("port") or 0)
            for item in listeners if isinstance(item, Mapping) and item.get("protocol") == "tcp"
        }
        dns_refresh_error = ""
        try:
            self.dns.refresh(self.identity_hostnames, now=now)
        except Exception as exc:  # DNS enrichment must never stop flow collection.
            dns_refresh_error = f"{type(exc).__name__}: {exc}"[:240]
            LOG.warning(
                "DNS evidence refresh failed; connection flow collection will continue: %s",
                dns_refresh_error,
            )
        dns_failures = dict(sorted(self.dns.last_errors.items())[:16])
        socket_flows, socket_ok, attribution_counts = self._socket_flows()
        service_labels = {int(port): str(name) for port, name in self.config.service_port_names}
        observations: list[dict[str, Any]] = []
        for index, flow in enumerate(socket_flows):
            remote = normalize_ip(flow.remote_host)
            geo = self.geoip.lookup(remote) if remote else {}
            dns_evidence = self._dns_evidence_for(remote, now=now)
            observations.append(
                socket_observation(
                    flow,
                    now=now,
                    listener_ports=listener_ports,
                    local_addresses=local_addresses,
                    host_netns=self.host_netns,
                    service_labels=service_labels,
                    geo=geo,
                    dns_evidence=dns_evidence,
                    attribution_failure_reason=getattr(self, "_socket_failure_reasons", {}).get(index, ""),
                )
            )
        conntrack_text, conntrack_ok, conntrack_source = self._conntrack_text()
        conntrack_rows = parse_conntrack(conntrack_text) if conntrack_ok else []
        route_resolver = RouteResolver(self.command_runner)
        neighbor_rows = self._neighbor_rows()
        forwarded_count = 0
        for flow in conntrack_rows[:10_000]:
            remote = flow.original_dst
            geo = self.geoip.lookup(remote) if remote else {}
            dns_evidence = self._dns_evidence_for(remote, now=now)
            observation = forwarded_observation(
                flow,
                now=now,
                local_addresses=local_addresses,
                aliases=self.config.peer_aliases,
                route_resolver=route_resolver,
                neighbor_rows=neighbor_rows,
                service_labels=service_labels,
                geo=geo,
                dns_evidence=dns_evidence,
            )
            if observation is not None:
                observations.append(observation)
                if observation.get("origin_type") == "forwarded_client":
                    forwarded_count += 1
        # Deduplicate exact source identities while retaining separate sockets.
        unique = {str(item["flow_id"]): item for item in observations}
        successful_sources: list[str] = []
        if socket_ok:
            successful_sources.append("host_socket")
        if conntrack_ok:
            successful_sources.append("conntrack")
        lifecycle = self.storage.observe(
            list(unique.values()),
            now=now,
            successful_sources=successful_sources,
        )
        counts = self.storage.counts()
        elapsed_ms = round((time.monotonic() - started) * 1000, 1)
        result = {
            "model_version": "edgewatch.connection.v1",
            "collection_ok": socket_ok,
            "local_address_inventory_ok": address_ok,
            "socket_source": "ss_extended",
            "conntrack_available": conntrack_ok,
            "conntrack_source": conntrack_source,
            "identity_hostnames": list(self.identity_hostnames),
            "dns_refresh_ok": not dns_refresh_error and not dns_failures,
            "dns_refresh_error": dns_refresh_error,
            "dns_failures": dns_failures,
            "attribution": attribution_counts,
            "forwarded_flows_observed": forwarded_count,
            "observations_this_cycle": len(unique),
            "collection_duration_ms": elapsed_ms,
            "lifecycle": lifecycle,
            **counts,
            "limitations": [
                "Processes running on another device are not observable without endpoint telemetry",
                "Traffic that does not traverse EdgeWatch is not visible unless an external telemetry adapter reports it",
                "Container namespaces not visible to the host socket table remain unknown in this candidate",
            ],
        }
        network = snapshot.setdefault("network", {})
        if isinstance(network, dict):
            network["connection_intelligence"] = result
        self.last_collection = result
        return result

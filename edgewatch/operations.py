from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any

from . import __version__
from .config import AppConfig, TopologyService

STATUS_RANK = {
    "healthy": 0,
    "unknown": 1,
    "degraded": 2,
    "unavailable": 3,
}

SEVERITY_RANK = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


class OperationsError(RuntimeError):
    """Raised when an operations summary cannot be built safely."""


def _number(value: Any, default: float = 0.0) -> float:
    try:
        result = float(value)
    except (TypeError, ValueError):
        return default
    return result if result == result else default


def _text(value: Any, default: str = "", limit: int = 300) -> str:
    result = str(value or default).strip()
    return result[:limit]


def _slug(value: Any) -> str:
    text = re.sub(r"[^a-z0-9]+", "-", _text(value).lower()).strip("-")
    return text[:120] or "item"


def _status(value: Any) -> str:
    normalized = _text(value, "unknown").lower()
    return normalized if normalized in STATUS_RANK else "unknown"


def _worst_status(values: list[str], default: str = "healthy") -> str:
    if not values:
        return default
    return max((_status(value) for value in values), key=lambda item: STATUS_RANK[item])


def _service_map(snapshot: dict[str, Any]) -> dict[str, dict[str, Any]]:
    security = snapshot.get("security")
    services = security.get("services") if isinstance(security, dict) else []
    result: dict[str, dict[str, Any]] = {}
    if isinstance(services, list):
        for item in services:
            if not isinstance(item, dict):
                continue
            name = _text(item.get("name"))
            if name:
                result[name.lower()] = item
    return result


def _find_service(services: dict[str, dict[str, Any]], name: str) -> dict[str, Any] | None:
    needle = name.lower()
    exact = services.get(needle)
    if exact is not None:
        return exact
    return next((row for key, row in services.items() if needle in key), None)


def _url_check_map(snapshot: dict[str, Any]) -> dict[str, dict[str, Any]]:
    checks = snapshot.get("url_checks")
    result: dict[str, dict[str, Any]] = {}
    if isinstance(checks, list):
        for item in checks:
            if not isinstance(item, dict):
                continue
            name = _text(item.get("name"))
            if name:
                result[name.lower()] = item
    return result


def _find_url_check(checks: dict[str, dict[str, Any]], name: str) -> dict[str, Any] | None:
    return checks.get(name.strip().lower())


def _wireguard_map(snapshot: dict[str, Any]) -> dict[str, dict[str, Any]]:
    rows = snapshot.get("wireguard")
    result: dict[str, dict[str, Any]] = {}
    if isinstance(rows, list):
        for item in rows:
            if not isinstance(item, dict):
                continue
            name = _text(item.get("name"))
            if name:
                result[name.lower()] = item
    return result


def _find_peer(peers: dict[str, dict[str, Any]], name: str) -> dict[str, Any] | None:
    needle = name.strip().lower()
    if not needle:
        return None
    exact = peers.get(needle)
    if exact is not None:
        return exact
    return next((row for key, row in peers.items() if needle in key), None)


def _check(
    *,
    identifier: str,
    category: str,
    title: str,
    status: str,
    summary: str,
    detail: str,
    impact: str,
    action: str,
    affects_users: bool = False,
    source: str = "current snapshot",
) -> dict[str, Any]:
    return {
        "id": _slug(identifier),
        "category": _text(category, "Operations", 80),
        "title": _text(title, "Operational check", 160),
        "status": _status(status),
        "summary": _text(summary, limit=240),
        "detail": _text(detail, limit=600),
        "impact": _text(impact, limit=420),
        "action": _text(action, limit=420),
        "affects_users": bool(affects_users),
        "source": _text(source, "current snapshot", 120),
    }


def _service_check(name: str, row: dict[str, Any]) -> dict[str, Any]:
    active = bool(row.get("active"))
    status = "healthy" if active else "unavailable"
    normalized = name.lower()
    normalized_base = normalized.removesuffix(".service")
    affects_users = normalized_base in {
        "caddy",
        "edgewatch-web",
        "oauth2-proxy",
        "wg-quick@wg0",
    }

    if normalized_base == "caddy":
        impact = (
            "Public HTTPS services behind this VPS should remain reachable."
            if active
            else "Public HTTPS services behind this VPS may be unavailable."
        )
        action = "Review the Caddy unit and its recent journal entries." if not active else "No action required."
    elif normalized_base == "edgewatch-agent":
        impact = (
            "Dashboard data is being refreshed by the privileged collector."
            if active
            else "The dashboard may stop receiving fresh system and connection data."
        )
        action = "Review edgewatch-agent and confirm it can write the runtime snapshot." if not active else "No action required."
    elif normalized_base == "edgewatch-web":
        impact = (
            "The protected dashboard service is available."
            if active
            else "The EdgeWatch dashboard is unavailable through its local web service."
        )
        action = "Review edgewatch-web permissions, imports, and startup logs." if not active else "No action required."
    elif normalized_base == "oauth2-proxy":
        impact = (
            "Authenticated dashboard requests can be authorized before reaching EdgeWatch."
            if active
            else "Users may be unable to authenticate to the protected EdgeWatch dashboard."
        )
        action = (
            "Review oauth2-proxy, its provider configuration, and the Caddy forward-auth route."
            if not active
            else "No action required."
        )
    elif normalized_base.startswith("wg-quick@"):
        impact = (
            "The configured private tunnel interface is active."
            if active
            else "Private services reached through this WireGuard interface may be unavailable."
        )
        action = "Review the WireGuard unit, interface configuration, and peer connectivity." if not active else "No action required."
    elif normalized_base == "ssh":
        impact = (
            "Administrative SSH access is available."
            if active
            else "Remote administrative SSH access may be unavailable."
        )
        action = "Review the SSH service locally or through the provider console." if not active else "No action required."
    else:
        impact = (
            f"{name} is reporting active."
            if active
            else f"Functions provided by {name} may be unavailable."
        )
        action = f"Review the {name} service and its recent journal entries." if not active else "No action required."

    state = _text(row.get("state"), "active" if active else "unknown")
    detail = _text(row.get("detail"))
    return _check(
        identifier=f"service-{name}",
        category="Service",
        title=name,
        status=status,
        summary=f"Service state: {state}",
        detail=detail or f"systemd reported {state}.",
        impact=impact,
        action=action,
        affects_users=affects_users,
        source="systemd current state",
    )


def _endpoint_check(row: dict[str, Any]) -> list[dict[str, Any]]:
    name = _text(row.get("name"), "Endpoint")
    ok = row.get("ok")
    standby = bool(row.get("standby"))
    pending = bool(row.get("pending"))
    retry_summary = f"Confirming endpoint failure ({row.get('failure_attempts')}/{row.get('required_attempts')} attempts)."
    latency = row.get("latency_ms")
    status_text = _text(row.get("status"), "unknown")
    detail = _text(row.get("detail"), "No endpoint detail was supplied.")
    latency_text = f" in {int(_number(latency))} ms" if latency is not None else ""
    rows = [
        _check(
            identifier=f"endpoint-{name}",
            category="Endpoint",
            title=name,
            status="healthy" if ok is True or standby else "unavailable" if ok is False else "unknown",
            summary=(
                "Standby offline as expected." if standby and ok is False else
                "Standby availability is being checked." if standby and ok is None else
                retry_summary if pending else f"Endpoint reachable{latency_text}."
                if ok is True else f"Endpoint check failed with status {status_text}."
                if ok is False else "Awaiting a confirmed endpoint result."
            ),
            detail=detail,
            impact=(
                "This standby may remain offline while the primary serves users."
                if standby and ok is not True else
                "The configured endpoint responded within its accepted HTTP status range."
                if ok is True
                else "Users may be unable to reach the service represented by this endpoint."
                if ok is False else "No operational impact has been confirmed."
            ),
            action=(
                "No action required."
                if ok or standby
                else "Verify DNS, Caddy routing, the private path, and the destination service."
            ),
            affects_users=ok is False and not standby,
            source="configured URL check",
        )
    ]

    certificate = row.get("certificate")
    if isinstance(certificate, dict) and certificate:
        days = certificate.get("days_remaining")
        if days is not None:
            remaining = _number(days)
            warning_days = max(1, int(_number(row.get("certificate_warn_days"), 21)))
            if remaining < 0:
                cert_status = "unavailable"
                cert_summary = f"TLS certificate expired {abs(remaining):.1f} days ago."
                cert_impact = "Clients may reject the HTTPS connection."
                cert_action = "Restore certificate renewal and reload the public edge service."
            elif remaining <= warning_days:
                cert_status = "degraded"
                cert_summary = f"TLS certificate expires in approximately {remaining:.1f} days."
                cert_impact = "No current outage is confirmed, but renewal should be verified before expiry."
                cert_action = "Confirm ACME renewal can complete and DNS still points to this VPS."
            else:
                cert_status = "healthy"
                cert_summary = f"TLS certificate has approximately {remaining:.1f} days remaining."
                cert_impact = "The certificate is within the configured freshness window."
                cert_action = "No action required."
            rows.append(
                _check(
                    identifier=f"tls-{name}",
                    category="TLS",
                    title=f"{name} certificate",
                    status=cert_status,
                    summary=cert_summary,
                    detail=_text(certificate.get("expires_at"), "Certificate expiry was observed during the endpoint check."),
                    impact=cert_impact,
                    action=cert_action,
                    affects_users=cert_status == "unavailable",
                    source="live TLS handshake",
                )
            )
    return rows


def _peer_check(row: dict[str, Any], required_by: list[str]) -> dict[str, Any]:
    name = _text(row.get("name"), "WireGuard peer")
    online = bool(row.get("online"))
    required = bool(required_by)
    status = "healthy" if online else "unavailable"
    handshake = _text(row.get("latest_handshake"), "never")
    if online:
        impact = (
            f"Private paths through {name} are currently available."
            if required
            else f"{name} is currently online."
        )
        action = "No action required."
    else:
        impact = (
            f"Configured services depending on {name} may be unavailable: {', '.join(required_by)}."
            if required
            else f"User-facing traffic through the monitored tunnel {name} is unavailable."
        )
        action = "Verify the remote peer service, Internet access, tunnel configuration, and keepalive."
    return _check(
        identifier=f"wireguard-{name}",
        category="Tunnel",
        title=name,
        status=status,
        summary="WireGuard peer online." if online else f"WireGuard peer offline; last handshake {handshake}.",
        detail=_text(row.get("error")) or f"Latest observed handshake: {handshake}.",
        impact=impact,
        action=action,
        affects_users=not online,
        source="current WireGuard handshake",
    )


def _topology_service_status(
    definition: TopologyService,
    peers: dict[str, dict[str, Any]],
    urls: dict[str, dict[str, Any]],
) -> tuple[str, str, str, str, str]:
    requirements: list[tuple[str, bool | None, str]] = []
    peer = _find_peer(peers, definition.peer_name) if definition.peer_name else None
    if definition.peer_name:
        requirements.append(
            (
                f"WireGuard peer {definition.peer_name}",
                bool(peer.get("online")) if peer else None,
                _text(peer.get("latest_handshake"), "never") if peer else "not observed",
            )
        )
    for check_name in definition.check_names:
        check = _find_url_check(urls, check_name)
        requirements.append(
            (
                f"Endpoint {check_name}",
                check.get("ok") if check else None,
                _text(check.get("status"), "not observed") if check else "not configured in snapshot",
            )
        )

    evaluated = requirements
    if definition.check_policy == "any" and definition.check_names:
        peer_requirements = requirements[:1] if definition.peer_name else []
        endpoints = requirements[len(peer_requirements):]
        signals = [value for _name, value, _detail in endpoints]
        available = True if True in signals else False if all(value is False for value in signals) else None
        evaluated = peer_requirements + [("Any configured service path", available, "primary / standby")]
    known = [healthy for _name, healthy, _detail in evaluated if healthy is not None]
    if not requirements or not known:
        status = "unknown"
    elif all(known) and len(known) == len(evaluated):
        status = "healthy"
    elif all(known):
        status = "unknown"
    elif not any(known):
        status = "unavailable"
    else:
        status = "degraded"

    requirement_text = "; ".join(
        f"{name}: {'healthy' if healthy else 'failed' if healthy is False else 'unknown'} ({detail})"
        for name, healthy, detail in requirements
    ) or "No live dependency requirements were configured."

    if status == "healthy":
        summary = "A configured service path is healthy." if definition.check_policy == "any" else "All configured live dependencies are healthy."
        impact = f"{definition.name} should be reachable through its configured {definition.path} path."
        action = "No action required."
    elif status == "degraded":
        summary = "At least one dependency is healthy and at least one needs attention."
        impact = f"{definition.name} may be intermittently or partially unavailable."
        action = "Review the failed dependency before changing the service itself."
    elif status == "unavailable":
        summary = "No configured live dependency is currently healthy."
        impact = f"{definition.name} is likely unavailable through its configured path."
        action = "Restore the tunnel or endpoint checks shown in the dependency details."
    else:
        summary = "No current live signal can confirm this configured service path."
        impact = f"EdgeWatch cannot currently determine whether {definition.name} is reachable."
        action = "Associate the service with a WireGuard peer or configured URL check."

    return status, summary, requirement_text, impact, action


def _map_assets_check(static_dir: Path | None) -> dict[str, Any]:
    if static_dir is None:
        return _check(
            identifier="map-assets",
            category="Visibility",
            title="Local map assets",
            status="unknown",
            summary="Map asset location was not supplied to the operations evaluator.",
            detail="No filesystem path was inspected.",
            impact="The connection map may fall back to a non-geographic view.",
            action="Confirm the packaged static map directory is available.",
            source="local package files",
        )
    archive = static_dir / "maps" / "edgewatch.pmtiles"
    required = (
        static_dir / "vendor" / "maplibre-gl-csp.js",
        static_dir / "vendor" / "maplibre-gl-csp-worker.js",
        static_dir / "vendor" / "pmtiles.js",
        static_dir / "maps" / "sprites" / "v4" / "dark.json",
        static_dir / "maps" / "fonts" / "Noto Sans Regular" / "0-255.pbf",
    )
    missing = [path.name for path in required if not path.is_file()]
    archive_ok = archive.is_file() and archive.stat().st_size >= 127
    healthy = archive_ok and not missing
    return _check(
        identifier="map-assets",
        category="Visibility",
        title="Local map assets",
        status="healthy" if healthy else "degraded",
        summary="Local map assets are ready." if healthy else "One or more local map assets are missing.",
        detail=(
            f"PMTiles archive size: {archive.stat().st_size} bytes."
            if archive_ok
            else "PMTiles archive is missing or too small."
        ) + (f" Missing support files: {', '.join(missing)}." if missing else ""),
        impact=(
            "Public connections can be placed on the bundled local map."
            if healthy
            else "The world map may be unavailable, but monitoring and topology remain operational."
        ),
        action="No action required." if healthy else "Restore the bundled PMTiles, sprite, font, and JavaScript assets.",
        source="local package files",
    )


def build_operations(
    snapshot: dict[str, Any],
    config: AppConfig,
    static_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Build bounded operations intelligence from the current snapshot only.

    The function does not write files, create tables, retain events, or increase
    polling frequency. It converts data already collected by EdgeWatch into a
    dependency-aware operational summary.
    """

    services = _service_map(snapshot)
    urls = _url_check_map(snapshot)
    peers = _wireguard_map(snapshot)
    checks: list[dict[str, Any]] = []

    for name, row in services.items():
        checks.append(_service_check(_text(row.get("name"), name), row))

    raw_url_checks = snapshot.get("url_checks")
    if isinstance(raw_url_checks, list):
        for row in raw_url_checks:
            if isinstance(row, dict):
                checks.extend(_endpoint_check(row))

    peer_dependencies: dict[str, list[str]] = {}
    for definition in config.topology_services:
        if definition.peer_name:
            peer_dependencies.setdefault(definition.peer_name.lower(), []).append(definition.name)

    raw_peers = snapshot.get("wireguard")
    if isinstance(raw_peers, list):
        for row in raw_peers:
            if not isinstance(row, dict):
                continue
            name = _text(row.get("name"), "WireGuard peer")
            required_by = peer_dependencies.get(name.lower(), [])
            checks.append(_peer_check(row, required_by))

    for definition in config.topology_services:
        status, summary, detail, impact, action = _topology_service_status(
            definition, peers, urls
        )
        checks.append(
            _check(
                identifier=f"dependency-{definition.name}",
                category="Dependency",
                title=definition.name,
                status=status,
                summary=summary,
                detail=detail,
                impact=impact,
                action=action,
                affects_users=status in {"degraded", "unavailable"},
                source="configured topology and current checks",
            )
        )

    linode = snapshot.get("linode_firewall")
    if isinstance(linode, dict) and linode.get("enabled"):
        ok = bool(linode.get("ok"))
        checks.append(
            _check(
                identifier="linode-firewall",
                category="Cloud edge",
                title="Linode Cloud Firewall",
                status="healthy" if ok else "unavailable",
                summary="Cloud firewall attachment and policy verified." if ok else "Cloud firewall is not in the expected state.",
                detail=(
                    f"Status {_text(linode.get('status'), 'unknown')}; attached {bool(linode.get('attached'))}; "
                    f"inbound policy {_text(linode.get('inbound_policy'), 'unknown')}."
                ),
                impact="The public edge retains its expected provider firewall layer." if ok else "Public exposure may differ from the intended cloud firewall policy.",
                action="No action required." if ok else "Attach and enable the intended firewall with the configured inbound policy.",
                affects_users=False,
                source="Linode API current state",
            )
        )

    dns_rows = snapshot.get("dns_alignment")
    if isinstance(dns_rows, list):
        for row in dns_rows:
            if not isinstance(row, dict):
                continue
            hostname = _text(row.get("hostname"), "Configured hostname")
            matches = bool(row.get("matches_interface"))
            addresses = row.get("addresses") if isinstance(row.get("addresses"), list) else []
            checks.append(
                _check(
                    identifier=f"dns-{hostname}",
                    category="DNS",
                    title=hostname,
                    status="healthy" if matches else "unavailable",
                    summary="DNS resolves to this VPS." if matches else "DNS does not resolve to an observed public interface address.",
                    detail=f"Resolved addresses: {', '.join(str(value) for value in addresses) or 'none'}.",
                    impact="Public clients should reach this VPS." if matches else "Public clients may be sent to the wrong destination or receive no route.",
                    action="No action required." if matches else "Correct the DNS record or remove the hostname from expected_public_hostnames.",
                    affects_users=not matches,
                    source="current DNS resolution",
                )
            )

    system = snapshot.get("system") if isinstance(snapshot.get("system"), dict) else {}
    capacity_specs = (
        ("disk", "Root filesystem space", system.get("disk_percent"), float(config.disk_warn_percent)),
        ("inode", "Root filesystem inodes", system.get("inode_percent"), float(config.inode_warn_percent)),
        ("memory", "Memory utilization", system.get("memory_percent"), float(config.memory_warn_percent)),
    )
    for identifier, title, raw_value, threshold in capacity_specs:
        if raw_value is None:
            status = "unknown"
            summary = "Current utilization was not present in the snapshot."
            detail = f"Configured warning threshold: {threshold:.1f}%."
            impact = "EdgeWatch cannot currently assess this capacity signal."
            action = "Confirm the collector is producing the expected host metric."
        else:
            value = _number(raw_value)
            status = (
                "unavailable"
                if value >= 98.5
                else "degraded"
                if value >= threshold
                else "healthy"
            )
            summary = f"Current utilization is {value:.1f}%."
            detail = f"Configured warning threshold: {threshold:.1f}%."
            impact = (
                "Current utilization is below the configured warning threshold."
                if status == "healthy"
                else "Sustained growth could affect EdgeWatch or other VPS services."
            )
            action = (
                "No action required."
                if status == "healthy"
                else "Identify the source of utilization before the resource is exhausted."
            )
        checks.append(
            _check(
                identifier=f"capacity-{identifier}",
                category="Capacity",
                title=title,
                status=status,
                summary=summary,
                detail=detail,
                impact=impact,
                action=action,
                affects_users=status == "unavailable",
                source="current host metrics",
            )
        )

    geoip = snapshot.get("geoip") if isinstance(snapshot.get("geoip"), dict) else {}
    files = geoip.get("files") if isinstance(geoip.get("files"), list) else []
    geoip_stale = any(bool(row.get("stale")) for row in files if isinstance(row, dict))
    geoip_ready = bool(geoip.get("city_available"))
    checks.append(
        _check(
            identifier="geoip",
            category="Visibility",
            title="Local GeoIP databases",
            status="healthy" if geoip_ready and not geoip_stale else "degraded",
            summary=(
                "Local GeoIP data is available and within its freshness threshold."
                if geoip_ready and not geoip_stale
                else "Local GeoIP data is missing or older than its freshness threshold."
            ),
            detail=f"City database available: {geoip_ready}; stale file observed: {geoip_stale}.",
            impact="Connection monitoring continues; only approximate geographic and ASN context is affected.",
            action="No action required." if geoip_ready and not geoip_stale else "Run geoipupdate or restore the local MaxMind database files.",
            source="local GeoIP files",
        )
    )
    checks.append(_map_assets_check(Path(static_dir) if static_dir is not None else None))

    posture = snapshot.get("posture") if isinstance(snapshot.get("posture"), dict) else {}
    insights = posture.get("insights") if isinstance(posture.get("insights"), list) else []
    threat_rows = [
        row
        for row in insights
        if isinstance(row, dict) and _text(row.get("category")).lower() == "threat activity"
    ]
    highest_threat = max(
        (_text(row.get("severity"), "low").lower() for row in threat_rows),
        key=lambda value: SEVERITY_RANK.get(value, 0),
        default="none",
    )

    issue_checks = [row for row in checks if row["status"] in {"degraded", "unavailable"}]
    unknown_checks = [row for row in checks if row["status"] == "unknown"]
    user_checks = [row for row in issue_checks if row["affects_users"]]
    if any(row["status"] == "unavailable" for row in user_checks):
        overall_status = "unavailable"
        user_impact_level = "confirmed"
        user_impact_summary = "At least one current dependency indicates likely user impact."
    elif user_checks:
        overall_status = "degraded"
        user_impact_level = "possible"
        user_impact_summary = "A degraded dependency could affect users, but no complete outage is confirmed."
    elif any(row["status"] == "unavailable" for row in issue_checks):
        overall_status = "degraded"
        user_impact_level = "none"
        user_impact_summary = "No configured user-facing dependency is currently identified as affected."
    elif issue_checks:
        overall_status = "degraded"
        user_impact_level = "none"
        user_impact_summary = "No current user impact is identified."
    elif unknown_checks:
        overall_status = "unknown"
        user_impact_level = "none"
        user_impact_summary = (
            "No current user impact is identified, but one or more checks lack a current signal."
        )
    else:
        overall_status = "healthy"
        user_impact_level = "none"
        user_impact_summary = "No current user impact is identified."

    capacity_checks = [row for row in checks if row["category"] == "Capacity"]
    capacity_status = _worst_status([row["status"] for row in capacity_checks])
    capacity_issue = next(
        (row for row in sorted(capacity_checks, key=lambda item: STATUS_RANK[item["status"]], reverse=True) if row["status"] != "healthy"),
        None,
    )
    capacity_summary = capacity_issue["summary"] if capacity_issue else "Disk, inode, and memory utilization are below warning thresholds."

    connections = snapshot.get("network", {}).get("connections", {}) if isinstance(snapshot.get("network"), dict) else {}
    if not isinstance(connections, dict):
        connections = {}

    caddy = _find_service(services, "caddy")
    _find_service(services, "edgewatch-agent")
    _find_service(services, "edgewatch-web")
    auth = _find_service(services, "oauth2-proxy")
    wg_rows = [row for row in (snapshot.get("wireguard") or []) if isinstance(row, dict)]
    wg_online = sum(1 for row in wg_rows if row.get("online"))
    if not wg_rows:
        wg_status = "unknown"
    elif wg_online == len(wg_rows):
        wg_status = "healthy"
    elif wg_online:
        wg_status = "degraded"
    else:
        wg_status = "unavailable"

    snapshot_epoch = int(_number(snapshot.get("generated_epoch")))
    snapshot_age_seconds = max(0, int(time.time()) - snapshot_epoch) if snapshot_epoch > 0 else None
    snapshot_freshness_limit = max(30, int(config.sample_interval_seconds) * 5)
    if snapshot_age_seconds is None:
        collector_status = "unknown"
        collector_detail = "Collector status unknown"
    elif snapshot_age_seconds <= snapshot_freshness_limit:
        collector_status = "healthy"
        collector_detail = "Collector active"
    else:
        collector_status = "degraded"
        collector_detail = f"Collector snapshot stale ({snapshot_age_seconds} seconds old)"

    # A successful architecture response is direct positive evidence that the
    # unprivileged edgewatch-web runtime is serving the architecture endpoint.
    web_status = "healthy"
    web_detail = "web active"

    def service_node_status(row: dict[str, Any] | None) -> str:
        if row is None:
            return "unknown"
        return "healthy" if row.get("active") else "unavailable"

    nodes: list[dict[str, Any]] = [
        {
            "id": "internet",
            "eyebrow": "PUBLIC NETWORK",
            "title": "Internet clients",
            "status": "healthy",
            "detail": f"{int(_number(connections.get('public_peer_count')))} public peers and {int(_number(connections.get('public_connection_count')))} established public connections.",
            "impact": "Represents current observed public traffic, not an external availability probe.",
            "action": "Review connection intelligence when unexpected clients appear.",
            "metric": "Current socket sample",
        },
        {
            "id": "caddy",
            "eyebrow": "PUBLIC EDGE",
            "title": "Caddy reverse proxy",
            "status": service_node_status(caddy),
            "detail": ("Caddy service status is unknown." if caddy is None else "HTTPS edge service is active." if caddy.get("active") else "Caddy service is not active."),
            "impact": "Routes authenticated public HTTPS traffic to EdgeWatch and configured services.",
            "action": "Review the Caddy unit and journal if unavailable.",
            "metric": f"{int(_number(connections.get('public_connection_count')))} public TCP",
        },
        *(
            [
                {
                    "id": "oauth2-proxy",
                    "eyebrow": "AUTHENTICATION",
                    "title": "oauth2-proxy",
                    "status": service_node_status(auth),
                    "detail": (
                        "Authentication proxy is active."
                        if auth and auth.get("active")
                        else "Authentication proxy is not reporting active."
                    ),
                    "impact": "Authorizes protected dashboard requests before they reach EdgeWatch.",
                    "action": "Review oauth2-proxy and its provider configuration if unavailable.",
                    "metric": "Caddy forward auth",
                }
            ]
            if auth is not None
            else []
        ),
        {
            "id": "edgewatch",
            "eyebrow": "OBSERVABILITY",
            "title": "EdgeWatch",
            "status": _worst_status([collector_status, web_status]),
            "detail": f"{collector_detail}; {web_detail}.",
            "impact": "Provides the current operational and security view.",
            "action": "Review edgewatch-agent and edgewatch-web when degraded.",
            "metric": f"{int(_number(connections.get('established')))} TCP classified",
        },
        {
            "id": "wireguard",
            "eyebrow": "PRIVATE TUNNEL",
            "title": "WireGuard",
            "status": wg_status,
            "detail": f"{wg_online}/{len(wg_rows)} configured peers currently online.",
            "impact": "Carries traffic to configured private service dependencies.",
            "action": "Review stale peer handshakes when degraded or unavailable.",
            "metric": f"{int(_number(connections.get('internal_connection_count')))} internal TCP",
        },
    ]
    dashboard_source = "oauth2-proxy" if auth is not None else "caddy"
    dashboard_status = (
        _worst_status([service_node_status(caddy), service_node_status(auth)])
        if auth is not None
        else service_node_status(caddy)
    )
    links: list[dict[str, Any]] = [
        {
            "source": "internet",
            "target": "caddy",
            "status": service_node_status(caddy),
            "label": f"{int(_number(connections.get('public_connection_count')))} active",
        },
        *(
            [
                {
                    "source": "caddy",
                    "target": "oauth2-proxy",
                    "status": service_node_status(auth),
                    "label": "forward auth",
                }
            ]
            if auth is not None
            else []
        ),
        {
            "source": dashboard_source,
            "target": "edgewatch",
            "status": dashboard_status,
            "label": "dashboard",
        },
        {
            "source": "caddy",
            "target": "wireguard",
            "status": wg_status,
            "label": f"{int(_number(connections.get('internal_connection_count')))} private",
        },
    ]

    for definition in config.topology_services[:4]:
        status, summary, detail, impact, action = _topology_service_status(
            definition, peers, urls
        )
        node_id = f"service-{_slug(definition.name)}"
        nodes.append(
            {
                "id": node_id,
                "eyebrow": _text(definition.eyebrow, "SERVICE", 40),
                "title": _text(definition.name, "Configured service", 80),
                "status": status,
                "detail": detail,
                "impact": impact,
                "action": action,
                "metric": _text(definition.link_label, "Configured path", 80),
            }
        )
        links.append(
            {
                "source": "caddy" if definition.path == "edge" else "wireguard",
                "target": node_id,
                "status": status,
                "label": _text(definition.link_label, "Configured path", 60),
            }
        )

    sorted_checks = sorted(
        checks,
        key=lambda row: (
            STATUS_RANK[row["status"]],
            int(row["affects_users"]),
            row["category"],
            row["title"],
        ),
        reverse=True,
    )

    return {
        "version": __version__,
        "scope": "current_snapshot_only",
        "storage_impact": "none",
        "overall": {
            "status": overall_status,
            "label": {
                "healthy": "Healthy",
                "degraded": "Degraded",
                "unavailable": "Unavailable",
                "unknown": "Unknown",
            }[overall_status],
            "summary": (
                "All evaluated operational dependencies are healthy."
                if overall_status == "healthy"
                else (
                    f"{len(unknown_checks)} current operational check{'s' if len(unknown_checks) != 1 else ''} lack a signal."
                    if overall_status == "unknown"
                    else f"{len(issue_checks)} current operational item{'s' if len(issue_checks) != 1 else ''} need attention."
                )
            ),
        },
        "user_impact": {
            "level": user_impact_level,
            "summary": user_impact_summary,
            "affected_checks": [row["id"] for row in user_checks],
        },
        "threats": {
            "count": len(threat_rows),
            "highest_severity": highest_threat,
            "summary": (
                "No current threat-pattern finding is active."
                if not threat_rows
                else f"{len(threat_rows)} current threat-pattern finding{'s' if len(threat_rows) != 1 else ''}; highest severity {highest_threat}."
            ),
        },
        "service_issues": {
            "count": len(issue_checks),
            "user_affecting_count": len(user_checks),
            "unknown_count": len(unknown_checks),
            "summary": (
                f"{len(issue_checks)} current item{'s' if len(issue_checks) != 1 else ''} need attention."
                if issue_checks
                else (
                    f"{len(unknown_checks)} current check{'s' if len(unknown_checks) != 1 else ''} lack a signal."
                    if unknown_checks
                    else "No current service, dependency, capacity, or configuration issue was identified."
                )
            ),
        },
        "capacity": {
            "status": capacity_status,
            "summary": capacity_summary,
        },
        "checks": sorted_checks,
        "topology": {
            "nodes": nodes,
            "links": links,
        },
        "limitations": [
            "This view uses the current snapshot and configured dependency relationships only.",
            "No new event retention, request history, raw log storage, or additional polling is introduced.",
            "A healthy local service state does not replace an independent external availability probe.",
        ],
    }

"""Viewer-safe dashboard projections for EdgeWatch 0.6.1 R1.

The module intentionally reads only the current sanitized collector snapshot and
local SQLite state.  It never calls a reputation provider and never serializes
raw JSON, credentials, request headers, cookies, query strings, or administrator
objects.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
import sqlite3
import time
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .flow_storage import FlowStorage

DISPLAY_STATE_PRIORITY = (
    "blocked",
    "malicious",
    "suspicious",
    "review",
    "administration",
    "known",
    "unknown",
    "recently_ended",
)

DISPLAY_STATES: dict[str, dict[str, Any]] = {
    "blocked": {"label": "Actively blocked", "priority": 800, "tone": "danger", "color_token": "blocked"},  # nosec B105: CSS color token, not a credential
    "malicious": {"label": "Malicious reputation", "priority": 700, "tone": "danger", "color_token": "malicious"},  # nosec B105: CSS color token, not a credential
    "suspicious": {"label": "Suspicious", "priority": 600, "tone": "warning", "color_token": "suspicious"},  # nosec B105: CSS color token, not a credential
    "review": {"label": "Review recommended", "priority": 500, "tone": "caution", "color_token": "review"},  # nosec B105: CSS color token, not a credential
    "administration": {"label": "Administration", "priority": 400, "tone": "info", "color_token": "administration"},  # nosec B105: CSS color token, not a credential
    "known": {"label": "Known client context", "priority": 300, "tone": "normal", "color_token": "known"},  # nosec B105: CSS color token, not a credential
    "unknown": {"label": "Unrecognized client context", "priority": 200, "tone": "neutral", "color_token": "unknown"},  # nosec B105: CSS color token, not a credential
    "recently_ended": {"label": "Recently ended", "priority": 100, "tone": "muted", "color_token": "recently_ended"},  # nosec B105: CSS color token, not a credential
}

DIRECTION_PATTERNS: dict[str, dict[str, Any]] = {
    "inbound": {"label": "Inbound", "line_pattern": "dashed", "dash_array": [6, 4]},
    "outbound": {"label": "Outbound", "line_pattern": "dotted", "dash_array": [1, 4]},
    "mixed": {"label": "Mixed", "line_pattern": "dash_dot", "dash_array": [7, 3, 1, 3]},
    "recently_ended": {"label": "Recently ended", "line_pattern": "faded", "dash_array": [4, 5]},
}

_ACTIVITY_LABELS = {
    "streaming": "Streaming",
    "administration": "Administration",
    "browsing": "Browsing",
    "api": "API activity",
    "ssh": "SSH",
    "background": "Background service",
    "unknown": "Network connection",
}
_TRUST_LABELS = {
    "known": "Known client context",
    "unknown": "Unrecognized client context",
    "review": "Review recommended",
    "suspicious": "Suspicious",
    "malicious": "Malicious reputation",
}
_PROTECTION_LABELS = {
    "observed": "Observed",
    "allowed": "Allowed",
    "temporarily_allowed": "Temporarily allowed",
    "blocked": "Actively blocked",
    "reputation_assisted_block": "Reputation-assisted block",
    "none": "No active protection state",
}

_SENSITIVE_KEY = re.compile(
    r"(?i)(authorization|cookie|session|token|api[_-]?key|password|secret|x-plex-token)\s*[:=]\s*[^\s,;]+"
)
_URL_QUERY = re.compile(r"(https?://[^\s?#]+)\?[^\s#]*")
_QUERY_FRAGMENT = re.compile(r"(?i)([?&](?:token|key|secret|password|auth|code)=)[^&\s]+")
_SAFE_TEXT = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _text(value: object, limit: int = 320) -> str:
    text = _SAFE_TEXT.sub("", str(value or "")).strip()
    text = _SENSITIVE_KEY.sub("[redacted]", text)
    text = _URL_QUERY.sub(r"\1?[redacted]", text)
    text = _QUERY_FRAGMENT.sub(r"\1[redacted]", text)
    return text[:limit]


def sanitize_reason(value: object, limit: int = 320) -> str:
    return _text(value, limit) or "No additional viewer-safe reason is available."


def normalize_ip(value: object) -> str:
    candidate = str(value or "").strip().strip("[]").split("%", 1)[0]
    if candidate.lower().startswith("::ffff:"):
        candidate = candidate[7:]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return ""


def connection_id(ip: str) -> str:
    normalized = normalize_ip(ip)
    return "conn_" + hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:20]


def address_family(ip: str) -> str:
    try:
        return "IPv6" if ipaddress.ip_address(ip).version == 6 else "IPv4"
    except ValueError:
        return "Unknown"


def normalize_direction(value: object, *, active: bool = True) -> str:
    if not active:
        return "recently_ended"
    direction = str(value or "").strip().lower()
    if direction in {"inbound", "outbound", "mixed"}:
        return direction
    return "mixed"


def direction_metadata(direction: str) -> dict[str, Any]:
    normalized = direction if direction in DIRECTION_PATTERNS else "mixed"
    return {"key": normalized, **DIRECTION_PATTERNS[normalized]}


def display_state(
    *,
    activity_type: str,
    trust_state: str,
    protection_state: str,
    active: bool,
) -> dict[str, Any]:
    if protection_state in {"blocked", "reputation_assisted_block"}:
        key = "blocked"
    elif trust_state == "malicious":
        key = "malicious"
    elif trust_state == "suspicious":
        key = "suspicious"
    elif trust_state == "review":
        key = "review"
    elif activity_type == "administration":
        key = "administration"
    elif trust_state == "known":
        key = "known"
    elif active:
        key = "unknown"
    else:
        key = "recently_ended"
    return {"key": key, **DISPLAY_STATES[key]}


def _readonly(path: Path) -> sqlite3.Connection | None:
    if not path.is_file():
        return None
    try:
        connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=1.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA query_only=ON")
        connection.execute("PRAGMA busy_timeout=750")
        return connection
    except sqlite3.Error:
        return None


def _table_exists(connection: sqlite3.Connection | None, table: str) -> bool:
    if connection is None:
        return False
    try:
        return connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
        ).fetchone() is not None
    except sqlite3.Error:
        return False


def _in_clause(values: Sequence[str]) -> tuple[str, list[str]]:
    return ",".join("?" for _ in values), list(values)


def _peer_geo(peer: Mapping[str, Any]) -> Mapping[str, Any]:
    geo = peer.get("geo")
    return geo if isinstance(geo, Mapping) else peer


def _location(peer: Mapping[str, Any]) -> str:
    geo = _peer_geo(peer)
    parts = [
        _text(geo.get("city"), 100),
        _text(geo.get("region") or geo.get("region_code"), 100),
        _text(geo.get("country") or geo.get("country_code"), 100),
    ]
    compact: list[str] = []
    for item in parts:
        if item and item not in compact:
            compact.append(item)
    return ", ".join(compact) or "Location unavailable"


def _session_map(snapshot: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    result: dict[str, Mapping[str, Any]] = {}
    plex = snapshot.get("plex") if isinstance(snapshot.get("plex"), Mapping) else {}
    sessions = plex.get("sessions") if isinstance(plex, Mapping) else []
    for session in sessions if isinstance(sessions, list) else []:
        if not isinstance(session, Mapping):
            continue
        ip = normalize_ip(session.get("address") or session.get("ip") or session.get("player_address"))
        state = str(session.get("state") or "").lower()
        if ip and state != "stopped":
            result[ip] = session
    return result


def _activity(peer: Mapping[str, Any], session: Mapping[str, Any] | None) -> tuple[str, str, str]:
    activity = peer.get("activity") if isinstance(peer.get("activity"), Mapping) else {}
    kind = str(activity.get("kind") or peer.get("activity_type") or "").lower()
    service = _text(peer.get("service") or peer.get("service_name"), 120)
    local_port = int(peer.get("local_port") or 0) if str(peer.get("local_port") or "").isdigit() else 0
    if session is not None:
        title = _text(session.get("title") or session.get("grandparent_title") or session.get("parent_title"), 160)
        return "streaming", "Plex", f"Streaming on Plex{f' · {title}' if title else ''}"
    if kind in {"edgewatch", "dashboard", "administration", "admin"}:
        return "administration", "EdgeWatch dashboard", "Administration"
    if kind in {"plex_notification", "service", "background"}:
        return "background", service or "Background service", "Background service connection"
    if kind in {"api", "webhook"}:
        return "api", service or "API", "API activity"
    if kind in {"browser", "browsing", "https"}:
        return "browsing", service or "HTTPS", "Browsing"
    if kind == "ssh" or local_port == 22 or "ssh" in service.lower():
        return "ssh", "SSH", "SSH connection"
    return "unknown", service or "Network service", "Network connection"


def _display_name(peer: Mapping[str, Any], session: Mapping[str, Any] | None, ip: str) -> str:
    profile = peer.get("connection_profile") if isinstance(peer.get("connection_profile"), Mapping) else {}
    candidates = [
        peer.get("display_name"),
        peer.get("name"),
        profile.get("display_name") if isinstance(profile, Mapping) else None,
        profile.get("device_name") if isinstance(profile, Mapping) else None,
        session.get("player") if session else None,
    ]
    for candidate in candidates:
        label = _text(candidate, 180)
        if label and label != ip:
            return label
    return ip


def _hostname(peer: Mapping[str, Any]) -> str:
    activity = peer.get("activity") if isinstance(peer.get("activity"), Mapping) else {}
    return _text(peer.get("hostname") or activity.get("hostname"), 253)


def _reputation_indicator(row: Mapping[str, Any] | None) -> dict[str, str]:
    if not row:
        return {"key": "unavailable", "label": "Reputation unavailable", "detail": "No cached reputation result is available."}
    verdict = str(row.get("verdict") or "unrated").lower()
    if verdict == "malicious" or int(row.get("malicious_count") or 0) > 0:
        return {"key": "malicious", "label": "Malicious reputation", "detail": "Cached provider evidence reports malicious reputation."}
    if verdict == "suspicious" or int(row.get("suspicious_count") or 0) > 0:
        return {"key": "suspicious", "label": "Suspicious reputation", "detail": "Cached provider evidence reports suspicious reputation."}
    if verdict in {"clean", "benign"}:
        return {"key": "no_material_evidence", "label": "No material malicious reputation evidence", "detail": "No material malicious reputation evidence was reported. This does not guarantee safety."}
    if verdict in {"not_applicable"}:
        return {"key": "not_applicable", "label": "Reputation not applicable", "detail": "The enabled provider set does not apply to this address."}
    summary = str(row.get("summary") or "").lower()
    if "scanner" in summary:
        return {"key": "informational_scanner", "label": "Informational scanner", "detail": "Cached evidence identifies scanner activity without a malicious verdict."}
    return {"key": "unavailable", "label": "Reputation unavailable", "detail": "Cached reputation evidence is unavailable or inconclusive."}


@dataclass
class ViewerRepository:
    protection_path: Path
    reputation_path: Path
    flow_path: Path | None = None

    def _flow_storage(self) -> FlowStorage | None:
        if self.flow_path is None or not Path(self.flow_path).is_file():
            return None
        try:
            storage = FlowStorage(self.flow_path)
            if storage.counts().get("historical_flows", 0) <= 0:
                return None
            return storage
        except (OSError, sqlite3.Error):
            return None

    @staticmethod
    def _legacy_direction_key(value: object, *, active: bool) -> str:
        key = str(value or "").strip().lower()
        if not active:
            return "recently_ended"
        if key in {"outbound_node", "outbound_forwarded"}:
            return "outbound"
        if key in {"inbound_node", "inbound_forwarded"}:
            return "inbound"
        if key in {"inbound", "outbound", "mixed"}:
            return key
        return "mixed"

    def _flow_connection_summaries(self, *, scope: str, limit: int, now: int) -> list[dict[str, Any]] | None:
        storage = self._flow_storage()
        if storage is None:
            return None
        try:
            rows = storage.viewer_aggregates(scope=scope, recent_seconds=300, limit=limit)
        except (OSError, sqlite3.Error, ValueError):
            return None
        ips = [normalize_ip(item.get("ip")) for item in rows]
        ips = [ip for ip in ips if ip]
        blocks, exceptions, decisions = self._protection_rows(ips, now)
        reputation, _providers = self._reputation_rows(ips)
        result: list[dict[str, Any]] = []
        for raw in rows:
            item = dict(raw)
            ip = normalize_ip(item.get("ip"))
            if not ip:
                continue
            active = bool(item.get("active"))
            rep = reputation.get(ip)
            indicator = _reputation_indicator(rep)
            devices = item.get("devices") if isinstance(item.get("devices"), list) else []
            origin_device = item.get("origin_device") if isinstance(item.get("origin_device"), Mapping) else {}
            process_names = [str(value) for value in item.get("processes", []) if str(value).strip()] if isinstance(item.get("processes"), list) else []
            recognized = bool(devices or origin_device or process_names or item.get("provider") or item.get("service_family"))
            if indicator["key"] == "malicious":
                trust_state = "malicious"
            elif indicator["key"] == "suspicious":
                trust_state = "suspicious"
            else:
                trust_state = "known" if recognized else "review"
            block = blocks.get(ip)
            exception = exceptions.get(ip)
            decision = decisions.get(ip)
            if block:
                protection_state = "reputation_assisted_block" if decision and (decision.get("reputation_changed_decision") or decision.get("reputation_changed_duration")) else "blocked"
            elif exception:
                protection_state = "temporarily_allowed" if exception.get("expires_at") else "allowed"
            elif decision:
                protection_state = "observed"
            else:
                protection_state = "none"
            activity_type = str(item.get("activity_type") or "background")
            direction_key = self._legacy_direction_key(item.get("direction_key") or item.get("connection_direction"), active=active)
            display = display_state(
                activity_type=activity_type, trust_state=trust_state, protection_state=protection_state, active=active
            )
            infrastructure = item.get("infrastructure_location") if isinstance(item.get("infrastructure_location"), Mapping) else {}
            client_location = item.get("client_location") if isinstance(item.get("client_location"), Mapping) else {}
            location_label = _text(infrastructure.get("label") or infrastructure.get("display_name"), 240) or "Remote infrastructure location unavailable"
            item.update(
                {
                    "model_version": str(item.get("model_version") or "edgewatch.connection.v1"),
                    "ip": ip,
                    "address_family": str(item.get("address_family") or address_family(ip)),
                    "trust_state": trust_state,
                    "trust_label": _TRUST_LABELS[trust_state],
                    "protection_state": protection_state,
                    "protection_label": _PROTECTION_LABELS[protection_state],
                    "connection_direction": direction_key,
                    "direction": direction_metadata(direction_key),
                    "direction_label": _text(item.get("direction"), 160) or DIRECTION_PATTERNS.get(direction_key, DIRECTION_PATTERNS["mixed"])["label"],
                    "location": location_label,
                    "remote_infrastructure_location": infrastructure,
                    "client_location": client_location,
                    "latitude": infrastructure.get("latitude"),
                    "longitude": infrastructure.get("longitude"),
                    "located": bool(infrastructure.get("latitude") is not None and infrastructure.get("longitude") is not None),
                    "accuracy_radius_km": infrastructure.get("accuracy_radius_km"),
                    "active_connection_count": int(item.get("active_flow_count") or 0),
                    "first_seen": int(item.get("first_observed") or item.get("first_seen") or 0),
                    "last_seen": int(item.get("last_observed") or item.get("last_seen") or now),
                    "seconds_since_seen": max(0, now - int(item.get("last_observed") or item.get("last_seen") or now)),
                    "display_state": display,
                    "reputation_indicator": indicator,
                    "current_block_status": "active" if block else "none",
                    "block_expires_at": int(block.get("expires_at") or 0) if block else 0,
                }
            )
            result.append(item)
        result.sort(key=lambda item: (-int(item["display_state"]["priority"]), -int(item.get("active_flow_count") or 0), str(item.get("display_name") or "").lower()))
        return result

    def _protection_rows(self, ips: Sequence[str], now: int) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
        blocks: dict[str, dict[str, Any]] = {}
        exceptions: dict[str, dict[str, Any]] = {}
        decisions: dict[str, dict[str, Any]] = {}
        connection = _readonly(self.protection_path)
        if connection is None or not ips:
            return blocks, exceptions, decisions
        try:
            clause, params = _in_clause(ips)
            if _table_exists(connection, "blocks"):
                query = (
                    f"SELECT ip,rule_id,category,reason,source,created_at,expires_at,active "
                    f"FROM blocks WHERE ip IN ({clause}) AND active=1 "
                    "AND (expires_at IS NULL OR expires_at>?) ORDER BY created_at DESC LIMIT 200"  # nosec B608: fixed SQL fragments; values are bound separately
                )
                for row in connection.execute(query, [*params, now]).fetchall():
                    blocks.setdefault(str(row["ip"]), dict(row))
            if _table_exists(connection, "exceptions"):
                query = (
                    f"SELECT ip,created_at,expires_at,reason,actor FROM exceptions "
                    f"WHERE ip IN ({clause}) AND (expires_at IS NULL OR expires_at>?) "
                    "ORDER BY created_at DESC LIMIT 200"  # nosec B608: fixed SQL fragments; values are bound separately
                )
                for row in connection.execute(query, [*params, now]).fetchall():
                    exceptions.setdefault(str(row["ip"]), dict(row))
            if _table_exists(connection, "intelligent_decisions"):
                query = (
                    f"SELECT decision_id,evaluated_at,source_ip,service_id,policy_id,local_risk,local_severity,"
                    "reputation_score,reputation_risk,reputation_verdict,reputation_confidence,provider_count,"
                    "provider_corroboration,combined_risk,combined_confidence,recommended_action,recommended_duration,"
                    "actual_action,actual_duration,enforcement_mode,enforcement_result,human_readable_summary,"
                    "reputation_changed_decision,reputation_changed_duration,provider_disagreement "
                    f"FROM intelligent_decisions WHERE source_ip IN ({clause}) "
                    "ORDER BY evaluated_at DESC,decision_id DESC LIMIT 500"  # nosec B608: fixed SQL fragments; values are bound separately
                )
                for row in connection.execute(query, params).fetchall():
                    decisions.setdefault(str(row["source_ip"]), dict(row))
        except sqlite3.Error:
            pass
        finally:
            connection.close()
        return blocks, exceptions, decisions

    def _reputation_rows(self, ips: Sequence[str]) -> tuple[dict[str, dict[str, Any]], dict[str, list[dict[str, Any]]]]:
        aggregate: dict[str, dict[str, Any]] = {}
        providers: dict[str, list[dict[str, Any]]] = defaultdict(list)
        connection = _readonly(self.reputation_path)
        if connection is None or not ips:
            return aggregate, providers
        try:
            clause, params = _in_clause(ips)
            if _table_exists(connection, "reputation_ips"):
                query = (
                    "SELECT ip,first_seen,last_seen,first_observed,last_observed,observation_count,last_checked,"
                    "score,reputation_risk,verdict,summary,provider_count,malicious_count,suspicious_count,"
                    "address_family,security_relevance,enforcement_eligible,eligibility_reason "
                    f"FROM reputation_ips WHERE ip IN ({clause})"  # nosec B608: fixed SQL fragments; values are bound separately
                )
                aggregate = {str(row["ip"]): dict(row) for row in connection.execute(query, params).fetchall()}
            if _table_exists(connection, "reputation_provider_results"):
                query = (
                    "SELECT ip,provider,checked_at,expires_at,status,verdict,risk_score,confidence,classification,summary "
                    f"FROM reputation_provider_results WHERE ip IN ({clause}) ORDER BY checked_at DESC"  # nosec B608: fixed SQL fragments; values are bound separately
                )
                for row in connection.execute(query, params).fetchall():
                    item = dict(row)
                    item["summary"] = sanitize_reason(item.get("summary"), 240)
                    providers[str(row["ip"])].append(item)
        except sqlite3.Error:
            pass
        finally:
            connection.close()
        return aggregate, providers

    def connection_summaries(self, snapshot: Mapping[str, Any], *, scope: str = "active", limit: int = 75, now: int | None = None) -> list[dict[str, Any]]:
        now = int(now or time.time())
        flow_rows = self._flow_connection_summaries(scope=scope, limit=max(1, min(int(limit), 100)), now=now)
        if flow_rows is not None:
            return flow_rows
        network = snapshot.get("network") if isinstance(snapshot.get("network"), Mapping) else {}
        connections = network.get("connections") if isinstance(network, Mapping) and isinstance(network.get("connections"), Mapping) else {}
        source = connections.get("recent_public_peers") if scope == "recent" else connections.get("public_peers")
        peers = [peer for peer in source if isinstance(peer, Mapping)] if isinstance(source, list) else []
        peers = peers[: max(1, min(int(limit), 100))]
        sessions = _session_map(snapshot)
        ips = [normalize_ip(peer.get("ip")) for peer in peers]
        ips = [ip for ip in ips if ip]
        blocks, exceptions, decisions = self._protection_rows(ips, now)
        reputation, _providers = self._reputation_rows(ips)
        result: list[dict[str, Any]] = []
        for peer in peers:
            ip = normalize_ip(peer.get("ip"))
            if not ip:
                continue
            active = bool(peer.get("active", scope != "recent"))
            session = sessions.get(ip)
            activity_type, service_relationship, activity_summary = _activity(peer, session)
            rep = reputation.get(ip)
            indicator = _reputation_indicator(rep)
            if indicator["key"] == "malicious":
                trust_state = "malicious"
            elif indicator["key"] == "suspicious":
                trust_state = "suspicious"
            else:
                name = _display_name(peer, session, ip)
                profile = peer.get("connection_profile") if isinstance(peer.get("connection_profile"), Mapping) else {}
                confirmed = bool(profile.get("confirmed")) if isinstance(profile, Mapping) else False
                recognized = name != ip or confirmed
                trust_state = "known" if recognized else "unknown"
                if not recognized and (activity_type == "unknown" or bool(peer.get("review"))):
                    trust_state = "review"
            block = blocks.get(ip)
            exception = exceptions.get(ip)
            decision = decisions.get(ip)
            if block:
                protection_state = "reputation_assisted_block" if decision and (decision.get("reputation_changed_decision") or decision.get("reputation_changed_duration")) else "blocked"
            elif exception:
                protection_state = "temporarily_allowed" if exception.get("expires_at") else "allowed"
            elif decision:
                protection_state = "observed"
            else:
                protection_state = "none"
            direction = normalize_direction(peer.get("direction"), active=active)
            display = display_state(
                activity_type=activity_type,
                trust_state=trust_state,
                protection_state=protection_state,
                active=active,
            )
            count = max(0, int(peer.get("connections") or 0))
            last_seen = int(peer.get("last_seen") or now)
            result.append(
                {
                    "connection_id": connection_id(ip),
                    "ip": ip,
                    "address_family": address_family(ip),
                    "display_name": _display_name(peer, session, ip),
                    "service": service_relationship,
                    "hostname": _hostname(peer),
                    "activity_type": activity_type,
                    "activity_label": _ACTIVITY_LABELS.get(activity_type, _ACTIVITY_LABELS["unknown"]),
                    "activity_summary": activity_summary,
                    "service_relationship": service_relationship,
                    "trust_state": trust_state,
                    "trust_label": _TRUST_LABELS[trust_state],
                    "protection_state": protection_state,
                    "protection_label": _PROTECTION_LABELS[protection_state],
                    "connection_direction": direction,
                    "direction": direction_metadata(direction),
                    "location": _location(peer),
                    "latitude": peer.get("latitude") or _peer_geo(peer).get("latitude"),
                    "longitude": peer.get("longitude") or _peer_geo(peer).get("longitude"),
                    "located": bool(peer.get("located")),
                    "accuracy_radius_km": peer.get("accuracy_radius_km") or _peer_geo(peer).get("accuracy_radius_km"),
                    "active_connection_count": count,
                    "active": active,
                    "first_seen": int(peer.get("first_seen") or 0),
                    "last_seen": last_seen,
                    "seconds_since_seen": max(0, now - last_seen),
                    "display_state": display,
                    "reputation_indicator": indicator,
                    "current_block_status": "active" if block else "none",
                    "block_expires_at": int(block.get("expires_at") or 0) if block else 0,
                }
            )
        result.sort(key=lambda item: (-int(item["display_state"]["priority"]), -int(item["active_connection_count"]), item["display_name"].lower()))
        return result

    def _provider_summary(self, ip: str) -> list[dict[str, Any]]:
        _aggregate, providers = self._reputation_rows([ip])
        rows: list[dict[str, Any]] = []
        for item in providers.get(ip, [])[:8]:
            status = str(item.get("status") or "unknown").lower()
            public_status = "available" if status not in {"error", "rate_limited"} else "unavailable"
            rows.append(
                {
                    "provider": _text(item.get("provider"), 80),
                    "status": public_status,
                    "verdict": _text(item.get("verdict"), 80) or "unknown",
                    "risk": item.get("risk_score"),
                    "confidence": item.get("confidence"),
                    "classification": _text(item.get("classification"), 120),
                    "summary": sanitize_reason(item.get("summary"), 240),
                    "checked_at": int(item.get("checked_at") or 0),
                }
            )
        return rows

    def connection_detail(self, snapshot: Mapping[str, Any], connection_key: str, *, now: int | None = None) -> dict[str, Any] | None:
        now = int(now or time.time())
        storage = self._flow_storage()
        flow_detail = None
        if storage is not None:
            try:
                flow_detail = storage.connection_detail(connection_key)
            except (OSError, sqlite3.Error, ValueError):
                flow_detail = None
        summaries = self.connection_summaries(snapshot, scope="active", limit=100, now=now)
        summaries.extend(self.connection_summaries(snapshot, scope="recent", limit=100, now=now))
        summary = next((item for item in summaries if item["connection_id"] == connection_key), None)
        if summary is None:
            return None
        ip = str(summary["ip"])
        blocks, exceptions, decisions = self._protection_rows([ip], now)
        reputation, _providers = self._reputation_rows([ip])
        rep = reputation.get(ip, {})
        decision = decisions.get(ip, {})
        block = blocks.get(ip, {})
        exception = exceptions.get(ip, {})
        detail = dict(summary)
        if isinstance(flow_detail, Mapping):
            detail.update(dict(flow_detail))
        detail.update(
            {
                "first_observed": int(rep.get("first_observed") or summary.get("first_seen") or 0),
                "last_observed": int(rep.get("last_observed") or summary.get("last_seen") or 0),
                "observation_count": int(rep.get("observation_count") or 0),
                "reputation_score": rep.get("score"),
                "reputation_risk": rep.get("reputation_risk"),
                "reputation_verdict": _text(rep.get("verdict"), 80) or "unrated",
                "reputation_summary": sanitize_reason(rep.get("summary"), 300),
                "provider_summary": self._provider_summary(ip),
                "reputation_affected_decision": bool(decision.get("reputation_changed_decision") or decision.get("reputation_changed_duration")),
                "local_protection_category": _text(block.get("category") or decision.get("policy_id"), 160) or "No active local category",
                "sanitized_reason": sanitize_reason(block.get("reason") or decision.get("human_readable_summary")),
                "decision_mode": _text(decision.get("enforcement_mode"), 40) or "none",
                "decision_result": _text(decision.get("enforcement_result"), 80) or "none",
                "combined_risk": decision.get("combined_risk"),
                "combined_confidence": decision.get("combined_confidence"),
                "current_block_status": "active" if block else "none",
                "block_expiration": int(block.get("expires_at") or 0),
                "allow_exception": {
                    "active": bool(exception),
                    "temporary": bool(exception and exception.get("expires_at")),
                    "expires_at": int(exception.get("expires_at") or 0) if exception else 0,
                },
                "recent_significant_activity": self.recent_activity(limit=10, ip=ip, now=now)["items"],
            }
        )
        return detail

    def provider_health(self, reputation_config: object, reputation_secrets: object) -> dict[str, Any]:
        if not bool(getattr(reputation_config, "enabled", False)):
            return {"status": "disabled", "label": "Disabled", "enabled": 0, "available": 0, "summary": "Reputation intelligence is disabled."}
        providers = ("abuseipdb", "greynoise", "spamhaus", "virustotal")
        enabled = [name for name in providers if bool(getattr(getattr(reputation_config, name, None), "enabled", False))]
        if not enabled:
            return {"status": "disabled", "label": "Disabled", "enabled": 0, "available": 0, "summary": "No reputation providers are enabled."}
        secret_names = {
            "abuseipdb": "abuseipdb_api_key",
            "greynoise": "greynoise_api_key",
            "spamhaus": "spamhaus_dqs_key",
            "virustotal": "virustotal_api_key",
        }
        configured = [name for name in enabled if bool(str(getattr(reputation_secrets, secret_names[name], "") or "").strip())]
        latest: dict[str, str] = {}
        connection = _readonly(self.reputation_path)
        if connection is not None:
            try:
                if _table_exists(connection, "reputation_provider_results"):
                    for name in enabled:
                        row = connection.execute(
                            "SELECT status FROM reputation_provider_results WHERE provider=? ORDER BY checked_at DESC LIMIT 1",
                            (name,),
                        ).fetchone()
                        if row:
                            latest[name] = str(row["status"] or "").lower()
            except sqlite3.Error:
                pass
            finally:
                connection.close()
        available = [name for name in configured if latest.get(name, "unknown") not in {"error", "rate_limited"}]
        if not configured:
            status, label = "unavailable", "Unavailable"
        elif len(available) == len(enabled):
            status, label = "healthy", "Healthy"
        elif available:
            status, label = "partial", "Partially available"
        else:
            status, label = "unavailable", "Unavailable"
        return {
            "status": status,
            "label": label,
            "enabled": len(enabled),
            "available": len(available),
            "summary": f"{len(available)} of {len(enabled)} enabled providers available",
        }

    def protection_records(self, kind: str, before: int = 0) -> dict[str, Any]:
        now = int(time.time())
        queries = {
            "active": ("SELECT id AS cursor, ip, category, created_at, expires_at FROM blocks WHERE active=1 AND (expires_at IS NULL OR expires_at>?)", now),
            "day": ("SELECT id AS cursor, ip, category, created_at, expires_at FROM blocks WHERE created_at>=?", now - 86400),
            "assisted": ("SELECT rowid AS cursor, source_ip AS ip, policy_id AS category, evaluated_at AS created_at, reputation_changed_duration AS changed_duration FROM intelligent_decisions WHERE actual_action='block' AND (reputation_changed_decision=1 OR reputation_changed_duration=1) AND evaluated_at>=?", now - 86400),
        }
        query, cutoff = queries[kind]
        connection = _readonly(self.protection_path)
        if connection is None:
            raise ValueError("Protection records unavailable")
        try:
            rows = connection.execute("SELECT * FROM (" + query + ") WHERE (?=0 OR cursor<?) ORDER BY cursor DESC LIMIT 51", (cutoff, before, before)).fetchall()  # nosec B608: fixed SQL fragments; values are bound separately
            return {"items": [dict(row) for row in rows[:50]], "next": rows[49]["cursor"] if len(rows) > 50 else None}
        finally:
            connection.close()

    def protection_summary(self, reputation_config: object, reputation_secrets: object, *, now: int | None = None) -> dict[str, Any]:
        now = int(now or time.time())
        result: dict[str, Any] = {
            "status": "Unavailable",
            "mode": "unknown",
            "active_blocks": 0,
            "blocks_last_24_hours": 0,
            "reputation_assisted_blocks": 0,
            "recent_significant_decisions": 0,
            "last_protection_event": 0,
            "reputation_health": self.provider_health(reputation_config, reputation_secrets),
        }
        connection = _readonly(self.protection_path)
        if connection is None:
            return result
        try:
            if _table_exists(connection, "intelligent_config"):
                row = connection.execute(
                    "SELECT mode,reputation_kill_switch FROM intelligent_config WHERE id=1"
                ).fetchone()
                if row:
                    result["mode"] = str(row["mode"])
                    if bool(row["reputation_kill_switch"]):
                        result["status"] = "Protection limited"
                    elif row["mode"] == "enforce":
                        result["status"] = "Protected"
                    elif row["mode"] == "shadow":
                        result["status"] = "Monitoring"
                    else:
                        result["status"] = "Disabled"
            if _table_exists(connection, "blocks"):
                result["active_blocks"] = int(connection.execute(
                    "SELECT COUNT(*) FROM blocks WHERE active=1 AND (expires_at IS NULL OR expires_at>?)", (now,)
                ).fetchone()[0])
                result["blocks_last_24_hours"] = int(connection.execute(
                    "SELECT COUNT(*) FROM blocks WHERE created_at>=?", (now - 86400,)
                ).fetchone()[0])
                row = connection.execute("SELECT MAX(created_at) FROM blocks").fetchone()
                result["last_protection_event"] = int(row[0] or 0)
            if _table_exists(connection, "intelligent_decisions"):
                result["reputation_assisted_blocks"] = int(connection.execute(
                    "SELECT COUNT(*) FROM intelligent_decisions WHERE actual_action='block' AND evaluated_at>=? "
                    "AND (reputation_changed_decision=1 OR reputation_changed_duration=1)", (now - 86400,)
                ).fetchone()[0])
                result["recent_significant_decisions"] = int(connection.execute(
                    "SELECT COUNT(*) FROM intelligent_decisions WHERE evaluated_at>=? AND "
                    "(enforcement_result='failed' OR (actual_action<>'block' AND (recommended_action='block' OR provider_disagreement=1)))",
                    (now - 86400,),
                ).fetchone()[0])
                row = connection.execute("SELECT MAX(evaluated_at) FROM intelligent_decisions").fetchone()
                result["last_protection_event"] = max(result["last_protection_event"], int(row[0] or 0))
            if _table_exists(connection, "audit_events"):
                row = connection.execute("SELECT MAX(ts) FROM audit_events").fetchone()
                result["last_protection_event"] = max(result["last_protection_event"], int(row[0] or 0))
        except sqlite3.Error:
            pass
        finally:
            connection.close()
        return result

    @staticmethod
    def encode_cursor(epoch: int) -> str:
        return base64.urlsafe_b64encode(str(max(0, int(epoch))).encode("ascii")).decode("ascii").rstrip("=")

    @staticmethod
    def decode_cursor(value: str | None) -> int | None:
        if not value:
            return None
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", value):
            raise ValueError("Invalid activity cursor")
        padded = value + "=" * (-len(value) % 4)
        try:
            epoch = int(base64.urlsafe_b64decode(padded.encode("ascii")).decode("ascii"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError("Invalid activity cursor") from exc
        if epoch < 0:
            raise ValueError("Invalid activity cursor")
        return epoch

    def recent_activity(self, *, limit: int = 12, cursor: str | None = None, ip: str | None = None, now: int | None = None) -> dict[str, Any]:
        _ = int(now or time.time())
        limit = max(1, min(int(limit), 50))
        before = self.decode_cursor(cursor)
        normalized_ip = normalize_ip(ip) if ip else ""
        events: list[dict[str, Any]] = []
        connection = _readonly(self.protection_path)
        if connection is None:
            return {"items": [], "next_cursor": None}
        try:
            if _table_exists(connection, "audit_events"):
                clauses, params = ["event_type IN ('blocked','manual_blocked','block_extended','unblocked','allow_created','allowed','allow_removed','block_expired','allow_expired','protection_failed')"], []
                if before is not None:
                    clauses.append("ts<?")
                    params.append(before)
                if normalized_ip:
                    clauses.append("ip=?")
                    params.append(normalized_ip)
                where = " WHERE " + " AND ".join(clauses) if clauses else ""
                rows = connection.execute(
                    "SELECT ts,event_type,ip,rule_id,detail,actor FROM audit_events" + where + " ORDER BY ts DESC,id DESC LIMIT ?",  # nosec B608: fixed SQL fragments; values are bound separately
                    [*params, limit * 5],
                ).fetchall()
                audit_titles = {
                    "blocked": "Automatic block applied",
                    "block_extended": "Block extended",
                    "manual_blocked": "Manual block applied",
                    "unblocked": "Block manually removed",
                    "allow_created": "Allow exception created",
                    "allowed": "Allow exception created",
                    "allow_removed": "Allow exception expired",
                    "block_expired": "Block expired",
                    "allow_expired": "Allow exception expired",
                    "protection_failed": "Protection action failed",
                }
                for row in rows:
                    event_type = str(row["event_type"] or "")
                    title = "Manual block applied" if event_type == "blocked" and row["rule_id"] == "manual" else audit_titles.get(event_type)
                    if not title:
                        continue
                    events.append(
                        {
                            "event_at": int(row["ts"]),
                            "event_type": event_type,
                            "title": title,
                            "ip": str(row["ip"] or ""),
                            "category": _text(row["rule_id"], 120),
                            "detail": sanitize_reason(row["detail"]),
                            "severity": "danger" if "block" in event_type or "failed" in event_type else "info",
                        }
                    )
            if _table_exists(connection, "intelligent_decisions"):
                clauses, params = ["(enforcement_result='failed' OR (actual_action<>'block' AND (recommended_action='block' OR provider_disagreement=1)))"], []
                if before is not None:
                    clauses.append("evaluated_at<?")
                    params.append(before)
                if normalized_ip:
                    clauses.append("source_ip=?")
                    params.append(normalized_ip)
                rows = connection.execute(
                    "SELECT evaluated_at,source_ip,policy_id,recommended_action,actual_action,enforcement_mode,enforcement_result,"
                    "human_readable_summary,reputation_changed_decision,reputation_changed_duration,provider_disagreement,actual_duration "
                    "FROM intelligent_decisions WHERE " + " AND ".join(clauses) + " ORDER BY evaluated_at DESC,decision_id DESC LIMIT ?",  # nosec B608: fixed SQL fragments; values are bound separately
                    [*params, limit * 5],
                ).fetchall()
                for row in rows:
                    if row["enforcement_result"] == "failed":
                        title, severity = "Protection action failed", "danger"
                    elif row["actual_action"] == "block":
                        # Only the firewall helper receipt confirms enforcement.
                        continue
                    elif row["recommended_action"] == "block" and row["enforcement_mode"] == "shadow":
                        title, severity = "Shadow recommendation recorded", "warning"
                    elif row["provider_disagreement"]:
                        title, severity = "Provider disagreement affected confidence", "warning"
                    else:
                        title, severity = "Suspicious activity observed", "warning"
                    events.append(
                        {
                            "event_at": int(row["evaluated_at"]),
                            "event_type": "intelligent_decision",
                            "title": title,
                            "ip": str(row["source_ip"] or ""),
                            "category": _text(row["policy_id"], 120),
                            "detail": sanitize_reason(row["human_readable_summary"]),
                            "duration_seconds": int(row["actual_duration"] or 0),
                            "severity": severity,
                        }
                    )
            if _table_exists(connection, "block_duration_adjustments"):
                clauses, params = [], []
                if before is not None:
                    clauses.append("a.created_at<?")
                    params.append(before)
                if normalized_ip:
                    clauses.append("d.source_ip=?")
                    params.append(normalized_ip)
                where = " WHERE " + " AND ".join(clauses) if clauses else ""
                rows = connection.execute(
                    "SELECT a.created_at,d.source_ip,d.policy_id,a.original_duration,a.revised_duration,a.reason "
                    "FROM block_duration_adjustments a JOIN intelligent_decisions d ON d.decision_id=a.decision_id" + where +  # nosec B608: fixed SQL fragments; values are bound separately
                    " ORDER BY a.created_at DESC,a.id DESC LIMIT ?",
                    [*params, limit * 3],
                ).fetchall()
                for row in rows:
                    events.append(
                        {
                            "event_at": int(row["created_at"]),
                            "event_type": "duration_extended",
                            "title": "Block duration extended",
                            "ip": str(row["source_ip"] or ""),
                            "category": _text(row["policy_id"], 120),
                            "detail": sanitize_reason(row["reason"]),
                            "original_duration_seconds": int(row["original_duration"] or 0),
                            "duration_seconds": int(row["revised_duration"] or 0),
                            "severity": "warning",
                        }
                    )
        except sqlite3.Error:
            pass
        finally:
            connection.close()

        events.sort(key=lambda item: int(item["event_at"]), reverse=True)
        grouped: list[dict[str, Any]] = []
        seen: set[tuple[str, str, int]] = set()
        for event in events:
            bucket = int(event["event_at"]) // 60
            key = (str(event["title"]), str(event.get("ip") or ""), bucket)
            if key in seen:
                continue
            seen.add(key)
            event["activity_id"] = "act_" + hashlib.sha256(
                f"{event['title']}|{event.get('ip','')}|{event['event_at']}".encode()
            ).hexdigest()[:18]
            event["connection_id"] = connection_id(event["ip"]) if normalize_ip(event.get("ip")) else None
            grouped.append(event)
            if len(grouped) >= limit:
                break
        next_cursor = self.encode_cursor(int(grouped[-1]["event_at"])) if len(grouped) == limit else None
        return {"items": grouped, "next_cursor": next_cursor}

    def viewer_summary(
        self,
        snapshot: Mapping[str, Any],
        reputation_config: object,
        reputation_secrets: object,
        *,
        scope: str = "active",
        connection_limit: int = 75,
        activity_limit: int = 12,
        now: int | None = None,
    ) -> dict[str, Any]:
        now = int(now or time.time())
        connections = self.connection_summaries(snapshot, scope=scope, limit=connection_limit, now=now)
        return {
            "generated_at": now,
            "scope": scope,
            "connections": connections,
            "connection_count": len(connections),
            "active_connection_count": sum(int(item["active_connection_count"]) for item in connections if item["active"]),
            "edge_protection": self.protection_summary(reputation_config, reputation_secrets, now=now),
            "recent_protection_activity": self.recent_activity(limit=activity_limit, now=now),
            "display_state_priority": list(DISPLAY_STATE_PRIORITY),
            "display_state_metadata": {
                "states": {key: dict(value) for key, value in DISPLAY_STATES.items()},
                "directions": {key: dict(value) for key, value in DIRECTION_PATTERNS.items()},
            },
        }

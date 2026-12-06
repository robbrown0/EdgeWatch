"""Lifecycle storage for EdgeWatch R9 normalized connection intelligence."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
import sqlite3
import time
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from .flow_intelligence import sanitize_observation

SCHEMA_VERSION = 1
SENSITIVE_KEY_RE = re.compile(
    r"(?i)(authorization|cookie|token|password|secret|client_secret|refresh_token|access_token|query_string|request_body|environment|cmdline|command_line)"
)
SENSITIVE_VALUE_RE = re.compile(
    r"(?i)(authorization\s*[:=]|cookie\s*[:=]|client_secret\s*[:=]|access_token\s*[:=]|refresh_token\s*[:=])"
)

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS flows (
    flow_id TEXT PRIMARY KEY,
    flow_key TEXT NOT NULL UNIQUE,
    aggregate_id TEXT NOT NULL,
    model_version TEXT NOT NULL,
    origin_type TEXT NOT NULL,
    origin_confidence TEXT NOT NULL,
    address_family TEXT NOT NULL,
    protocol TEXT NOT NULL,
    direction_key TEXT NOT NULL,
    direction_label TEXT NOT NULL,
    direction_confidence TEXT NOT NULL,
    remote_address TEXT NOT NULL,
    remote_port INTEGER NOT NULL,
    local_address TEXT NOT NULL,
    local_port INTEGER NOT NULL,
    source_address TEXT NOT NULL,
    source_port INTEGER NOT NULL,
    destination_address TEXT NOT NULL,
    destination_port INTEGER NOT NULL,
    process_name TEXT NOT NULL,
    pid INTEGER,
    process_start_time INTEGER,
    uid INTEGER,
    systemd_unit TEXT NOT NULL,
    container_runtime TEXT NOT NULL,
    container_id TEXT NOT NULL,
    container_name TEXT NOT NULL,
    device_name TEXT NOT NULL,
    device_address TEXT NOT NULL,
    ingress_interface TEXT NOT NULL,
    egress_interface TEXT NOT NULL,
    vpn_peer TEXT NOT NULL,
    provider TEXT NOT NULL,
    asn INTEGER,
    service_family TEXT NOT NULL,
    remote_service TEXT NOT NULL,
    telemetry_source TEXT NOT NULL,
    attribution_failure_reason TEXT NOT NULL,
    first_observed INTEGER NOT NULL,
    last_observed INTEGER NOT NULL,
    closed_at INTEGER,
    active INTEGER NOT NULL CHECK(active IN (0,1)),
    sample_count INTEGER NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_flows_active_last ON flows(active,last_observed DESC);
CREATE INDEX IF NOT EXISTS idx_flows_aggregate_active ON flows(aggregate_id,active,last_observed DESC);
CREATE INDEX IF NOT EXISTS idx_flows_remote ON flows(remote_address,remote_port,last_observed DESC);
CREATE INDEX IF NOT EXISTS idx_flows_local ON flows(local_address,local_port,last_observed DESC);
CREATE INDEX IF NOT EXISTS idx_flows_process ON flows(process_name,systemd_unit,last_observed DESC);
CREATE INDEX IF NOT EXISTS idx_flows_device ON flows(device_name,device_address,last_observed DESC);
CREATE INDEX IF NOT EXISTS idx_flows_container ON flows(container_runtime,container_id,container_name,last_observed DESC);
CREATE INDEX IF NOT EXISTS idx_flows_provider ON flows(provider,service_family,last_observed DESC);
CREATE INDEX IF NOT EXISTS idx_flows_interface ON flows(ingress_interface,egress_interface,last_observed DESC);
CREATE INDEX IF NOT EXISTS idx_flows_origin ON flows(origin_type,last_observed DESC);
CREATE TABLE IF NOT EXISTS flow_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_id TEXT NOT NULL,
    event_at INTEGER NOT NULL,
    event_type TEXT NOT NULL CHECK(event_type IN ('open','update','close')),
    changed_fields_json TEXT NOT NULL,
    FOREIGN KEY(flow_id) REFERENCES flows(flow_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_flow_events_flow_time ON flow_events(flow_id,event_at DESC,id DESC);
CREATE INDEX IF NOT EXISTS idx_flow_events_time ON flow_events(event_at DESC,id DESC);
CREATE TABLE IF NOT EXISTS device_aliases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    canonical_name TEXT NOT NULL,
    address TEXT NOT NULL,
    address_family TEXT NOT NULL,
    mac_address TEXT NOT NULL DEFAULT '',
    vpn_peer TEXT NOT NULL DEFAULT '',
    interface TEXT NOT NULL DEFAULT '',
    vlan TEXT NOT NULL DEFAULT '',
    device_type TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    actor TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
    UNIQUE(address,address_family)
);
CREATE INDEX IF NOT EXISTS idx_device_aliases_name ON device_aliases(canonical_name,active);
CREATE TABLE IF NOT EXISTS dns_evidence (
    hostname TEXT NOT NULL,
    address TEXT NOT NULL,
    address_family TEXT NOT NULL,
    resolved_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    ttl_seconds INTEGER NOT NULL,
    source TEXT NOT NULL,
    status TEXT NOT NULL,
    PRIMARY KEY(hostname,address,address_family)
);
CREATE INDEX IF NOT EXISTS idx_dns_evidence_address ON dns_evidence(address,expires_at DESC);
CREATE TABLE IF NOT EXISTS provider_catalog_state (
    catalog_name TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    version TEXT NOT NULL,
    retrieved_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    status TEXT NOT NULL,
    checksum TEXT NOT NULL,
    detail TEXT NOT NULL
);
"""


def _json(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=False)


def _load_json(value: object, default: Any) -> Any:
    try:
        parsed = json.loads(str(value or ""))
    except (ValueError, TypeError):
        return default
    return parsed


def _plain(value: object, limit: int = 240) -> str:
    return str(value or "").strip()[:limit]


def _number(value: object) -> int | None:
    try:
        return int(value) if value is not None and value != "" else None
    except (TypeError, ValueError):
        return None


def _endpoint(payload: Mapping[str, Any], name: str) -> Mapping[str, Any]:
    value = payload.get(name)
    return value if isinstance(value, Mapping) else {}


def _first_mapping(payload: Mapping[str, Any], name: str) -> Mapping[str, Any]:
    value = payload.get(name)
    if isinstance(value, Mapping):
        return value
    if isinstance(value, list):
        return next((item for item in value if isinstance(item, Mapping)), {})
    return {}


def _first_text(payload: Mapping[str, Any], name: str) -> str:
    value = payload.get(name)
    if isinstance(value, list):
        return _plain(next((item for item in value if item), ""))
    return _plain(value)


def _sensitive_scan(value: Any, path: str = "") -> list[str]:
    findings: list[str] = []
    if isinstance(value, Mapping):
        for key, child in value.items():
            key_text = str(key)
            child_path = f"{path}.{key_text}" if path else key_text
            if SENSITIVE_KEY_RE.search(key_text) and key_text not in {"socket_cookie"}:
                findings.append(child_path)
            findings.extend(_sensitive_scan(child, child_path))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            findings.extend(_sensitive_scan(child, f"{path}[{index}]"))
    elif isinstance(value, str) and SENSITIVE_VALUE_RE.search(value):
        findings.append(path or "value")
    return findings[:20]


def _connection_id(aggregate_id: str) -> str:
    return "conn_" + hashlib.sha256(aggregate_id.encode("utf-8")).hexdigest()[:20]


def _material_projection(payload: Mapping[str, Any]) -> dict[str, Any]:
    ignored = {"first_observed", "last_observed", "sample_count", "active", "duration_seconds", "historical_flow_count", "active_flow_count"}
    return {key: value for key, value in payload.items() if key not in ignored}


CURSOR_VERSION = 1
CURSOR_MAX_BYTES = 1024


def _query_fingerprint(filters: Mapping[str, str], active_only: bool) -> str:
    normalized = {
        str(key): str(value).strip()
        for key, value in sorted(filters.items())
        if str(value).strip()
    }
    body = _json({"active_only": bool(active_only), "filters": normalized})
    return hashlib.sha256(body.encode("utf-8")).hexdigest()[:24]


def _encode_query_cursor(*, snapshot_rowid: int, active: int, last_observed: int, flow_id: str, fingerprint: str) -> str:
    payload = {
        "v": CURSOR_VERSION,
        "s": int(snapshot_rowid),
        "a": int(active),
        "t": int(last_observed),
        "f": str(flow_id),
        "q": str(fingerprint),
    }
    encoded = base64.urlsafe_b64encode(_json(payload).encode("utf-8")).decode("ascii").rstrip("=")
    if len(encoded) > CURSOR_MAX_BYTES:
        raise ValueError("Connection query cursor is too large")
    return encoded


def _decode_query_cursor(value: str, *, fingerprint: str) -> dict[str, Any]:
    token = str(value or "").strip()
    if not token or len(token) > CURSOR_MAX_BYTES or not re.fullmatch(r"[A-Za-z0-9_-]+", token):
        raise ValueError("Connection query cursor is invalid")
    try:
        raw = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))
        decoded = json.loads(raw)
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Connection query cursor is invalid") from exc
    if not isinstance(decoded, dict) or set(decoded) != {"v", "s", "a", "t", "f", "q"}:
        raise ValueError("Connection query cursor is invalid")
    if decoded.get("v") != CURSOR_VERSION or decoded.get("q") != fingerprint:
        raise ValueError("Connection query cursor does not match this query")
    try:
        snapshot_rowid = int(decoded["s"])
        active = int(decoded["a"])
        last_observed = int(decoded["t"])
    except (TypeError, ValueError) as exc:
        raise ValueError("Connection query cursor is invalid") from exc
    flow_id = str(decoded.get("f") or "")
    if snapshot_rowid < 0 or active not in {0, 1} or last_observed < 0 or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,160}", flow_id):
        raise ValueError("Connection query cursor is invalid")
    return {
        "snapshot_rowid": snapshot_rowid,
        "active": active,
        "last_observed": last_observed,
        "flow_id": flow_id,
    }


class FlowStorage:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    @contextmanager
    def connect(self, *, readonly: bool = False) -> Iterator[sqlite3.Connection]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if readonly:
            connection = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True, timeout=2.0)
        else:
            connection = sqlite3.connect(self.path, timeout=8.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout=5000")
        if readonly:
            connection.execute("PRAGMA query_only=ON")
        try:
            yield connection
        finally:
            connection.close()

    def initialize(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as connection:
            connection.executescript(SCHEMA)
            connection.execute(
                "INSERT INTO schema_meta(key,value) VALUES('schema_version',?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (str(SCHEMA_VERSION),),
            )
            connection.commit()

    @staticmethod
    def _columns(payload: Mapping[str, Any], *, first_observed: int, last_observed: int, sample_count: int, active: int, closed_at: int | None) -> tuple[Any, ...]:
        local = _endpoint(payload, "local_endpoint")
        remote = _endpoint(payload, "remote_endpoint")
        original_source = _endpoint(payload, "original_source")
        original_destination = _endpoint(payload, "original_destination")
        process = _first_mapping(payload, "process_details")
        container = _first_mapping(payload, "container") or _first_mapping(payload, "containers")
        device = _first_mapping(payload, "origin_device") or _first_mapping(payload, "devices")
        return (
            _plain(payload.get("flow_id"), 80),
            _plain(payload.get("flow_key"), 2048),
            _plain(payload.get("aggregate_id"), 80),
            _plain(payload.get("model_version"), 80),
            _plain(payload.get("origin_type"), 64),
            _plain(payload.get("origin_confidence"), 24),
            _plain(payload.get("address_family"), 16),
            _plain(payload.get("protocol"), 16),
            _plain(payload.get("direction_key"), 32),
            _plain(payload.get("direction"), 120),
            _plain(payload.get("direction_confidence"), 24),
            _plain(remote.get("address"), 64),
            int(remote.get("port") or 0),
            _plain(local.get("address"), 64),
            int(local.get("port") or 0),
            _plain(original_source.get("address"), 64),
            int(original_source.get("port") or 0),
            _plain(original_destination.get("address") or remote.get("address"), 64),
            int(original_destination.get("port") or remote.get("port") or 0),
            _plain(process.get("name") or _first_text(payload, "processes"), 160),
            _number(process.get("pid")),
            _number(process.get("process_start_time")),
            _number(process.get("uid")),
            _plain(process.get("systemd_unit") or _first_text(payload, "systemd_units"), 240),
            _plain(container.get("runtime"), 40),
            _plain(container.get("id"), 128),
            _plain(container.get("name"), 160),
            _plain(device.get("canonical_name"), 200),
            _plain(device.get("address"), 64),
            _plain(payload.get("ingress_interface"), 64),
            _plain(payload.get("egress_interface"), 64),
            _plain(payload.get("tunnel_or_vpn_peer"), 200),
            _plain(payload.get("provider"), 240),
            _number(payload.get("asn")),
            _plain(payload.get("service_family"), 240),
            _plain(payload.get("remote_service") or _first_text(payload, "services"), 160),
            _plain(payload.get("telemetry_source"), 80),
            _plain(payload.get("attribution_failure_reason"), 80),
            int(first_observed),
            int(last_observed),
            closed_at,
            int(active),
            int(sample_count),
            _json(payload),
        )

    def observe(
        self,
        observations: Sequence[Mapping[str, Any]],
        *,
        now: int | None = None,
        successful_sources: Iterable[str] = ("host_socket", "conntrack"),
    ) -> dict[str, int]:
        now = int(now or time.time())
        normalized: list[dict[str, Any]] = []
        for raw in observations:
            payload = sanitize_observation(raw)
            findings = _sensitive_scan(payload)
            if findings:
                raise ValueError("Sensitive flow metadata was rejected: " + ", ".join(findings))
            if not payload.get("flow_id") or not payload.get("flow_key") or not payload.get("aggregate_id"):
                raise ValueError("Flow observation is missing stable identity")
            normalized.append(payload)
        observed_ids = {str(item["flow_id"]) for item in normalized}
        sources = sorted({_plain(source, 80) for source in successful_sources if _plain(source, 80)})
        opened = updated = closed = unchanged = 0
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            for payload in normalized:
                flow_id = str(payload["flow_id"])
                row = connection.execute(
                    "SELECT first_observed,last_observed,sample_count,active,payload_json FROM flows WHERE flow_id=?",
                    (flow_id,),
                ).fetchone()
                if row is None:
                    first = int(payload.get("first_observed") or now)
                    payload.update({"first_observed": first, "last_observed": now, "active": True, "sample_count": 1})
                    connection.execute(
                        """
                        INSERT INTO flows(
                            flow_id,flow_key,aggregate_id,model_version,origin_type,origin_confidence,address_family,
                            protocol,direction_key,direction_label,direction_confidence,remote_address,remote_port,
                            local_address,local_port,source_address,source_port,destination_address,destination_port,
                            process_name,pid,process_start_time,uid,systemd_unit,container_runtime,container_id,
                            container_name,device_name,device_address,ingress_interface,egress_interface,vpn_peer,
                            provider,asn,service_family,remote_service,telemetry_source,attribution_failure_reason,
                            first_observed,last_observed,closed_at,active,sample_count,payload_json
                        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                        """,
                        self._columns(payload, first_observed=first, last_observed=now, sample_count=1, active=1, closed_at=None),
                    )
                    connection.execute(
                        "INSERT INTO flow_events(flow_id,event_at,event_type,changed_fields_json) VALUES(?,?,?,?)",
                        (flow_id, now, "open", _json(["flow_opened"])),
                    )
                    opened += 1
                    continue
                first = int(row["first_observed"])
                sample_count = int(row["sample_count"]) + 1
                previous = _load_json(row["payload_json"], {})
                payload.update({"first_observed": first, "last_observed": now, "active": True, "sample_count": sample_count})
                previous_projection = _material_projection(previous if isinstance(previous, Mapping) else {})
                current_projection = _material_projection(payload)
                changed_fields = sorted(
                    key for key in set(previous_projection) | set(current_projection)
                    if previous_projection.get(key) != current_projection.get(key)
                )
                connection.execute(
                    """
                    UPDATE flows SET
                        flow_key=?,aggregate_id=?,model_version=?,origin_type=?,origin_confidence=?,address_family=?,
                        protocol=?,direction_key=?,direction_label=?,direction_confidence=?,remote_address=?,remote_port=?,
                        local_address=?,local_port=?,source_address=?,source_port=?,destination_address=?,destination_port=?,
                        process_name=?,pid=?,process_start_time=?,uid=?,systemd_unit=?,container_runtime=?,container_id=?,
                        container_name=?,device_name=?,device_address=?,ingress_interface=?,egress_interface=?,vpn_peer=?,
                        provider=?,asn=?,service_family=?,remote_service=?,telemetry_source=?,attribution_failure_reason=?,
                        first_observed=?,last_observed=?,closed_at=?,active=?,sample_count=?,payload_json=?
                    WHERE flow_id=?
                    """,
                    self._columns(payload, first_observed=first, last_observed=now, sample_count=sample_count, active=1, closed_at=None)[1:] + (flow_id,),
                )
                if changed_fields or not int(row["active"]):
                    connection.execute(
                        "INSERT INTO flow_events(flow_id,event_at,event_type,changed_fields_json) VALUES(?,?,?,?)",
                        (flow_id, now, "update" if int(row["active"]) else "open", _json(changed_fields or ["flow_reopened"])),
                    )
                    updated += 1
                else:
                    unchanged += 1
            if sources:
                placeholders = ",".join("?" for _ in sources)
                active_rows = connection.execute(
                    f"SELECT flow_id,payload_json FROM flows WHERE active=1 AND telemetry_source IN ({placeholders})",  # nosec B608: fixed SQL fragments; values are bound separately
                    sources,
                ).fetchall()
                for row in active_rows:
                    flow_id = str(row["flow_id"])
                    if flow_id in observed_ids:
                        continue
                    payload = _load_json(row["payload_json"], {})
                    if not isinstance(payload, dict):
                        payload = {}
                    payload["active"] = False
                    payload["closed_at"] = now
                    payload["last_observed"] = int(payload.get("last_observed") or now)
                    connection.execute(
                        "UPDATE flows SET active=0,closed_at=?,payload_json=? WHERE flow_id=?",
                        (now, _json(payload), flow_id),
                    )
                    connection.execute(
                        "INSERT INTO flow_events(flow_id,event_at,event_type,changed_fields_json) VALUES(?,?,?,?)",
                        (flow_id, now, "close", _json(["flow_closed"])),
                    )
                    closed += 1
            connection.commit()
        return {"opened": opened, "updated": updated, "closed": closed, "unchanged": unchanged, "observed": len(normalized)}

    def prune(self, retention_days: int, *, now: int | None = None) -> dict[str, int]:
        now = int(now or time.time())
        days = max(1, min(365, int(retention_days)))
        cutoff = now - days * 86400
        event_cutoff = now - max(days, 30) * 86400
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            event_deleted = connection.execute("DELETE FROM flow_events WHERE event_at<?", (event_cutoff,)).rowcount
            flow_deleted = connection.execute(
                "DELETE FROM flows WHERE active=0 AND COALESCE(closed_at,last_observed)<?",
                (cutoff,),
            ).rowcount
            dns_deleted = connection.execute("DELETE FROM dns_evidence WHERE expires_at<?", (now - 86400,)).rowcount
            connection.commit()
        return {"flows_deleted": int(flow_deleted), "events_deleted": int(event_deleted), "dns_deleted": int(dns_deleted)}

    def counts(self) -> dict[str, int]:
        with self.connect(readonly=True) as connection:
            row = connection.execute(
                "SELECT COUNT(*) AS total, SUM(active) AS active, SUM(sample_count) AS samples FROM flows"
            ).fetchone()
            events = connection.execute("SELECT COUNT(*) FROM flow_events").fetchone()[0]
        return {
            "active_flows": int(row["active"] or 0),
            "historical_flows": int(row["total"] or 0),
            "collection_samples": int(row["samples"] or 0),
            "lifecycle_events": int(events or 0),
        }

    def _rows(
        self,
        *,
        scope: str,
        recent_seconds: int,
        limit: int = 1000,
        aggregate_id: str | None = None,
    ) -> list[sqlite3.Row]:
        now = int(time.time())
        with self.connect(readonly=True) as connection:
            if aggregate_id is not None:
                rows = connection.execute(
                    "SELECT * FROM flows WHERE aggregate_id=? ORDER BY active DESC,last_observed DESC LIMIT ?",
                    (aggregate_id, int(limit)),
                ).fetchall()
            elif scope == "active":
                rows = connection.execute(
                    "SELECT * FROM flows WHERE active=1 ORDER BY last_observed DESC LIMIT ?", (int(limit),)
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT * FROM flows WHERE active=1 OR COALESCE(closed_at,last_observed)>=? ORDER BY active DESC,last_observed DESC LIMIT ?",
                    (now - max(1, int(recent_seconds)), int(limit)),
                ).fetchall()
        return rows

    def _alias_map(self) -> dict[str, dict[str, Any]]:
        with self.connect(readonly=True) as connection:
            rows = connection.execute(
                "SELECT canonical_name,address,address_family,mac_address,vpn_peer,interface,vlan,device_type,updated_at "
                "FROM device_aliases WHERE active=1"
            ).fetchall()
        return {str(row["address"]): dict(row) for row in rows}

    def viewer_aggregates(
        self,
        *,
        scope: str = "active",
        recent_seconds: int = 60,
        limit: int = 75,
        aggregate_id: str | None = None,
    ) -> list[dict[str, Any]]:
        if scope not in {"active", "recent"}:
            raise ValueError("Unsupported flow scope")
        rows = self._rows(
            scope=scope,
            recent_seconds=recent_seconds,
            limit=5000,
            aggregate_id=aggregate_id,
        )
        aliases = self._alias_map()
        groups: dict[str, list[sqlite3.Row]] = {}
        for row in rows:
            groups.setdefault(str(row["aggregate_id"]), []).append(row)
        result: list[dict[str, Any]] = []
        with self.connect(readonly=True) as connection:
            historical_counts = {
                str(row["aggregate_id"]): int(row["count"])
                for row in connection.execute(
                    "SELECT aggregate_id,COUNT(*) AS count FROM flows GROUP BY aggregate_id"
                ).fetchall()
            }
        for aggregate_id, group in groups.items():
            payloads = [_load_json(row["payload_json"], {}) for row in group]
            payloads = [item for item in payloads if isinstance(item, dict)]
            if not payloads:
                continue
            primary = max(payloads, key=lambda item: int(item.get("last_observed") or 0))
            active_rows = [row for row in group if int(row["active"])]
            first_seen = min(int(row["first_observed"]) for row in group)
            last_seen = max(int(row["last_observed"]) for row in group)
            sample_count = sum(int(row["sample_count"]) for row in group)
            remote_addresses = sorted({str(row["remote_address"]) for row in group if row["remote_address"]})
            remote_ports = sorted({int(row["remote_port"]) for row in group if int(row["remote_port"])})
            local_addresses = sorted({str(row["local_address"]) for row in group if row["local_address"]})
            local_ports = sorted({int(row["local_port"]) for row in group if int(row["local_port"])})
            processes = sorted({str(row["process_name"]) for row in group if row["process_name"]})
            services = sorted({str(row["remote_service"]) for row in group if row["remote_service"]})
            units = sorted({str(row["systemd_unit"]) for row in group if row["systemd_unit"]})
            devices = []
            seen_devices: set[str] = set()
            for payload in payloads:
                device = _first_mapping(payload, "origin_device") or _first_mapping(payload, "devices")
                if not device:
                    continue
                device = dict(device)
                address = _plain(device.get("address"), 64)
                if address in aliases:
                    alias = aliases[address]
                    device.update(
                        {
                            "canonical_name": alias["canonical_name"],
                            "identity_source": "administrator_override",
                            "identity_confidence": "Confirmed",
                            "identity_evidence": ["Administrator-assigned device alias"],
                            "user_defined_override": True,
                        }
                    )
                marker = _json(device)
                if marker not in seen_devices:
                    devices.append(device)
                    seen_devices.add(marker)
            origin_device = devices[0] if devices else dict(_first_mapping(primary, "origin_device"))
            remote_address = remote_addresses[0] if remote_addresses else ""
            provider = _plain(primary.get("provider"), 240)
            service_family = _plain(primary.get("service_family"), 240)
            display_name = service_family or provider or remote_address or "Connection"
            activity = _plain(primary.get("activity_classification"), 240)
            origin_type = _plain(primary.get("origin_type"), 64) or "origin_unknown"
            activity_type = "administration" if any(name in {"oauth2-proxy", "caddy"} for name in processes) else "background"
            if origin_type == "forwarded_client":
                activity_type = "browsing" if "HTTPS" in services else "background"
            active = bool(active_rows)
            duration = max(0, (int(time.time()) if active else last_seen) - first_seen)
            item = dict(primary)
            item.update(
                {
                    "connection_id": _connection_id(aggregate_id),
                    "aggregate_id": aggregate_id,
                    "flow_id": str(primary.get("flow_id") or ""),
                    "ip": remote_address,
                    "display_name": display_name,
                    "service": services[0] if services else _plain(primary.get("remote_service"), 160),
                    "activity_type": activity_type,
                    "activity_label": activity or (services[0] if services else "Network connection"),
                    "activity_summary": activity or (services[0] if services else "Network connection"),
                    "service_relationship": service_family or (services[0] if services else "Network service"),
                    "connection_direction": _plain(primary.get("direction_key"), 32),
                    "active_connection_count": len(active_rows),
                    "active_flow_count": len(active_rows),
                    "historical_flow_count": historical_counts.get(aggregate_id, len(group)),
                    "sample_count": sample_count,
                    "observation_count": sample_count,
                    "active": active,
                    "first_seen": first_seen,
                    "last_seen": last_seen,
                    "first_observed": first_seen,
                    "last_observed": last_seen,
                    "duration_seconds": duration,
                    "seconds_since_seen": max(0, int(time.time()) - last_seen),
                    "remote_addresses": remote_addresses,
                    "remote_ports": remote_ports,
                    "local_addresses": local_addresses,
                    "local_ports": local_ports,
                    "processes": processes,
                    "services": services,
                    "systemd_units": units,
                    "devices": devices,
                    "origin_device": origin_device,
                    "active_flows": [
                        {
                            **payload,
                            "duration_seconds": max(0, int(time.time()) - int(payload.get("first_observed") or first_seen)),
                        }
                        for payload, row in zip(payloads, group, strict=False)
                        if int(row["active"])
                    ],
                }
            )
            result.append(item)
        result.sort(
            key=lambda item: (
                not bool(item.get("active")),
                -int(item.get("active_flow_count") or 0),
                -int(item.get("last_observed") or 0),
                str(item.get("display_name") or "").lower(),
            )
        )
        return result[: max(1, min(int(limit), 100))]

    def connection_detail(self, connection_id: str) -> dict[str, Any] | None:
        if not re.fullmatch(r"conn_[0-9a-f]{20}", str(connection_id or "")):
            return None
        with self.connect(readonly=True) as connection:
            aggregate_rows = connection.execute("SELECT DISTINCT aggregate_id FROM flows").fetchall()
        aggregate_id = next(
            (str(row["aggregate_id"]) for row in aggregate_rows if _connection_id(str(row["aggregate_id"])) == connection_id),
            "",
        )
        if not aggregate_id:
            return None
        aggregates = self.viewer_aggregates(
            scope="recent",
            recent_seconds=365 * 86400,
            limit=1,
            aggregate_id=aggregate_id,
        )
        if not aggregates:
            return None
        match = aggregates[0]
        with self.connect(readonly=True) as connection:
            rows = connection.execute(
                "SELECT flow_id,first_observed,last_observed,closed_at,active,sample_count,payload_json "
                "FROM flows WHERE aggregate_id=? ORDER BY active DESC,last_observed DESC LIMIT 250",
                (aggregate_id,),
            ).fetchall()
            events = connection.execute(
                "SELECT e.flow_id,e.event_at,e.event_type,e.changed_fields_json FROM flow_events e "
                "JOIN flows f ON f.flow_id=e.flow_id WHERE f.aggregate_id=? "
                "ORDER BY e.event_at DESC,e.id DESC LIMIT 250",
                (aggregate_id,),
            ).fetchall()
        flow_rows = []
        for row in rows:
            payload = _load_json(row["payload_json"], {})
            if not isinstance(payload, dict):
                continue
            payload.update(
                {
                    "flow_id": row["flow_id"],
                    "first_observed": int(row["first_observed"]),
                    "last_observed": int(row["last_observed"]),
                    "closed_at": int(row["closed_at"] or 0),
                    "active": bool(row["active"]),
                    "sample_count": int(row["sample_count"]),
                    "duration_seconds": max(
                        0,
                        (int(time.time()) if row["active"] else int(row["closed_at"] or row["last_observed"]))
                        - int(row["first_observed"]),
                    ),
                }
            )
            flow_rows.append(payload)
        match["flows"] = flow_rows
        match["lifecycle_events"] = [
            {
                "flow_id": row["flow_id"],
                "event_at": int(row["event_at"]),
                "event_type": row["event_type"],
                "changed_fields": _load_json(row["changed_fields_json"], []),
            }
            for row in events
        ]
        return match

    def _query_parts(self, filters: Mapping[str, str], *, active_only: bool) -> tuple[list[str], list[Any]]:
        allowed = {
            "remote_ip": "remote_address",
            "local_ip": "local_address",
            "flow_id": "flow_id",
            "device": "device_name",
            "process": "process_name",
            "systemd_unit": "systemd_unit",
            "container": "container_name",
            "vpn_peer": "vpn_peer",
            "provider": "provider",
            "service_family": "service_family",
            "interface": None,
            "origin_type": "origin_type",
        }
        clauses: list[str] = []
        params: list[Any] = []
        for key, value in filters.items():
            if key not in allowed or not str(value).strip():
                continue
            text = str(value).strip()[:240]
            if key == "interface":
                clauses.append("(ingress_interface LIKE ? OR egress_interface LIKE ?)")
                params.extend([f"%{text}%", f"%{text}%"])
            elif key == "flow_id":
                clauses.append("flow_id=?")
                params.append(text)
            elif key in {"remote_ip", "local_ip", "origin_type"}:
                clauses.append(f"{allowed[key]}=?")
                params.append(text)
            elif key == "container":
                clauses.append("(container_name LIKE ? OR container_id LIKE ?)")
                params.extend([f"%{text}%", f"%{text}%"])
            else:
                clauses.append(f"{allowed[key]} LIKE ?")
                params.append(f"%{text}%")
        if active_only:
            clauses.append("active=1")
        return clauses, params

    @staticmethod
    def _query_row(row: sqlite3.Row) -> dict[str, Any] | None:
        payload = _load_json(row["payload_json"], {})
        if not isinstance(payload, dict):
            return None
        payload.update(
            {
                "flow_id": str(row["flow_id"]),
                "first_observed": int(row["first_observed"]),
                "last_observed": int(row["last_observed"]),
                "closed_at": int(row["closed_at"] or 0),
                "active": bool(row["active"]),
                "sample_count": int(row["sample_count"]),
            }
        )
        return payload

    def query_page(
        self,
        filters: Mapping[str, str],
        *,
        active_only: bool = False,
        limit: int = 25,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        page_size = max(1, min(int(limit), 50))
        fingerprint = _query_fingerprint(filters, active_only)
        clauses, params = self._query_parts(filters, active_only=active_only)
        boundary: dict[str, Any] | None = None
        if cursor:
            boundary = _decode_query_cursor(cursor, fingerprint=fingerprint)

        with self.connect(readonly=True) as connection:
            if boundary is None:
                row = connection.execute("SELECT COALESCE(MAX(rowid),0) AS value FROM flows").fetchone()
                snapshot_rowid = int(row["value"] if row else 0)
            else:
                snapshot_rowid = int(boundary["snapshot_rowid"])
            clauses.append("rowid<=?")
            params.append(snapshot_rowid)
            if boundary is not None:
                clauses.append(
                    "(active < ? OR (active = ? AND last_observed < ?) "
                    "OR (active = ? AND last_observed = ? AND flow_id < ?))"
                )
                params.extend(
                    [
                        boundary["active"],
                        boundary["active"],
                        boundary["last_observed"],
                        boundary["active"],
                        boundary["last_observed"],
                        boundary["flow_id"],
                    ]
                )
            where = " WHERE " + " AND ".join(clauses) if clauses else ""
            rows = connection.execute(
                "SELECT rowid,flow_id,payload_json,first_observed,last_observed,closed_at,active,sample_count FROM flows"
                + where  # nosec B608: fixed SQL fragments; values are bound separately
                + " ORDER BY active DESC,last_observed DESC,flow_id DESC LIMIT ?",
                [*params, page_size + 1],
            ).fetchall()

        has_more = len(rows) > page_size
        page_rows = rows[:page_size]
        items = [item for row in page_rows if (item := self._query_row(row)) is not None]
        next_cursor = None
        if has_more and page_rows:
            last = page_rows[-1]
            next_cursor = _encode_query_cursor(
                snapshot_rowid=snapshot_rowid,
                active=int(last["active"]),
                last_observed=int(last["last_observed"]),
                flow_id=str(last["flow_id"]),
                fingerprint=fingerprint,
            )
        return {
            "items": items,
            "count": len(items),
            "has_more": has_more,
            "next_cursor": next_cursor,
        }

    def query(self, filters: Mapping[str, str], *, active_only: bool = False, limit: int = 25) -> list[dict[str, Any]]:
        return self.query_page(filters, active_only=active_only, limit=min(int(limit), 50))["items"]

    def set_device_alias(self, *, address: str, canonical_name: str, actor: str, now: int | None = None) -> dict[str, Any]:
        now = int(now or time.time())
        try:
            parsed = ipaddress.ip_address(str(address).strip().strip("[]"))
        except ValueError as exc:
            raise ValueError("Device address is invalid") from exc
        name = _plain(canonical_name, 200)
        if not name:
            raise ValueError("Device alias is required")
        normalized = str(parsed)
        family = "IPv6" if parsed.version == 6 else "IPv4"
        with self.connect() as connection:
            connection.execute(
                """
                INSERT INTO device_aliases(canonical_name,address,address_family,created_at,updated_at,actor,active)
                VALUES(?,?,?,?,?,?,1)
                ON CONFLICT(address,address_family) DO UPDATE SET
                    canonical_name=excluded.canonical_name,updated_at=excluded.updated_at,actor=excluded.actor,active=1
                """,
                (name, normalized, family, now, now, _plain(actor, 254)),
            )
            connection.commit()
        return {
            "canonical_name": name,
            "address": normalized,
            "address_family": family,
            "updated_at": now,
            "identity_source": "administrator_override",
            "identity_confidence": "Confirmed",
        }

    def remove_device_alias(self, *, address: str, actor: str, now: int | None = None) -> bool:
        now = int(now or time.time())
        try:
            parsed = ipaddress.ip_address(str(address).strip().strip("[]"))
        except ValueError as exc:
            raise ValueError("Device address is invalid") from exc
        family = "IPv6" if parsed.version == 6 else "IPv4"
        with self.connect() as connection:
            changed = connection.execute(
                "UPDATE device_aliases SET active=0,updated_at=?,actor=? WHERE address=? AND address_family=? AND active=1",
                (now, _plain(actor, 254), str(parsed), family),
            ).rowcount
            connection.commit()
        return bool(changed)

    def upsert_dns_evidence(self, rows: Sequence[Mapping[str, Any]]) -> None:
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            for row in rows:
                connection.execute(
                    """
                    INSERT INTO dns_evidence(hostname,address,address_family,resolved_at,expires_at,ttl_seconds,source,status)
                    VALUES(?,?,?,?,?,?,?,?)
                    ON CONFLICT(hostname,address,address_family) DO UPDATE SET
                        resolved_at=excluded.resolved_at,expires_at=excluded.expires_at,ttl_seconds=excluded.ttl_seconds,
                        source=excluded.source,status=excluded.status
                    """,
                    (
                        _plain(row.get("hostname"), 253).lower().rstrip("."),
                        _plain(row.get("address"), 64),
                        _plain(row.get("address_family"), 16),
                        int(row.get("resolved_at") or 0),
                        int(row.get("expires_at") or 0),
                        int(row.get("ttl_seconds") or 0),
                        _plain(row.get("source"), 80),
                        _plain(row.get("status"), 40),
                    ),
                )
            connection.commit()

    def dns_for_address(self, address: str, *, now: int | None = None) -> list[dict[str, Any]]:
        now = int(now or time.time())
        with self.connect(readonly=True) as connection:
            rows = connection.execute(
                "SELECT hostname,address,address_family,resolved_at,expires_at,ttl_seconds,source,status "
                "FROM dns_evidence WHERE address=? ORDER BY expires_at DESC,hostname",
                (str(address),),
            ).fetchall()
        return [
            {
                **dict(row),
                "current": int(row["expires_at"]) > now and row["status"] == "ok",
            }
            for row in rows
        ]

    def diagnostics(self) -> dict[str, Any]:
        counts = self.counts()
        with self.connect(readonly=True) as connection:
            failures = [
                dict(row)
                for row in connection.execute(
                    "SELECT attribution_failure_reason AS reason,COUNT(*) AS count FROM flows "
                    "WHERE attribution_failure_reason<>'' GROUP BY attribution_failure_reason ORDER BY count DESC"
                ).fetchall()
            ]
            origins = [
                dict(row)
                for row in connection.execute(
                    "SELECT origin_type,COUNT(*) AS count,SUM(active) AS active FROM flows GROUP BY origin_type ORDER BY count DESC"
                ).fetchall()
            ]
            sources = [
                dict(row)
                for row in connection.execute(
                    "SELECT telemetry_source,COUNT(*) AS count,SUM(active) AS active FROM flows GROUP BY telemetry_source ORDER BY count DESC"
                ).fetchall()
            ]
            db_size = self.path.stat().st_size if self.path.exists() else 0
            schema = connection.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()
        return {
            **counts,
            "schema_version": int(schema[0]) if schema else 0,
            "database_path": str(self.path),
            "database_size_bytes": db_size,
            "origin_types": origins,
            "telemetry_sources": sources,
            "attribution_failures": failures,
        }

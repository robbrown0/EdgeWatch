from __future__ import annotations

import ipaddress
import json
import logging
import queue
import re
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import closing, contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .config import ReputationConfig, ReputationProviderConfig, ReputationSecrets

LOGGER = logging.getLogger("edgewatch.reputation")
PROVIDERS = ("abuseipdb", "greynoise", "spamhaus", "virustotal")
OBSERVATION_SOURCES = {
    "caddy_request",
    "protection_event",
    "network_snapshot",
    "plex_activity",
    "manual_query",
    "service_monitor",
    "legacy_r12",
    "unknown",
}
OBSERVATION_DIRECTIONS = {"inbound", "outbound", "internal", "manual", "unknown"}
SECURITY_RELEVANCE_VALUES = {
    "inbound_client",
    "outbound_dependency",
    "manual_lookup",
    "internal_address",
    "unknown_context",
}
SENSITIVE_KEY_RE = re.compile(
    r"(?:authorization|cookie|api[_-]?key|token|password|secret|credential|private[_-]?key|query|body)",
    re.I,
)
PATH_IDENTIFIER_RE = re.compile(r"^(?:\d+|[0-9a-f]{8,}|[A-Za-z0-9_-]{24,})$")
SPAMHAUS_CODES: dict[int, tuple[str, int, str]] = {
    1002: ("SBL", 95, "Listed in the Spamhaus Block List"),
    1003: ("CSS", 90, "Listed in the Spamhaus CSS dataset"),
    1004: ("XBL/CBL", 100, "Listed as an exploited system or malware vector"),
    1009: ("DROP", 100, "Listed in Spamhaus DROP"),
    1010: ("PBL", 10, "Policy listing for addresses that should not send direct SMTP"),
    1011: ("PBL", 10, "Policy listing for addresses that should not send direct SMTP"),
    1020: ("AUTHBL", 85, "Listed in Spamhaus AuthBL"),
}


@dataclass(frozen=True)
class ProviderCapability:
    supports_ipv4: bool
    supports_ipv6: bool
    requires_api_key: bool
    supports_anonymous_access: bool
    supports_forced_refresh: bool
    default_cache_seconds: int
    default_error_cache_seconds: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "supports_ipv4": self.supports_ipv4,
            "supports_ipv6": self.supports_ipv6,
            "requires_api_key": self.requires_api_key,
            "supports_anonymous_access": self.supports_anonymous_access,
            "supports_forced_refresh": self.supports_forced_refresh,
            "default_cache_seconds": self.default_cache_seconds,
            "default_error_cache_seconds": self.default_error_cache_seconds,
        }


PROVIDER_CAPABILITIES: dict[str, ProviderCapability] = {
    "abuseipdb": ProviderCapability(True, True, True, False, True, 86400, 900),
    "greynoise": ProviderCapability(True, False, False, True, True, 86400, 900),
    "spamhaus": ProviderCapability(True, True, True, False, True, 86400, 900),
    "virustotal": ProviderCapability(True, True, True, False, True, 86400, 900),
}


@dataclass(frozen=True)
class ProviderResult:
    ip: str
    provider: str
    checked_at: int
    expires_at: int
    status: str
    verdict: str
    risk_score: int | None
    summary: str
    details: dict[str, Any]
    error: str = ""
    cached: bool = False
    confidence: int | None = None
    malicious_signal: bool = False
    suspicious_signal: bool = False
    informational_signal: bool = False
    report_count: int | None = None
    distinct_reporter_count: int | None = None
    classification: str = ""
    is_tor: bool = False
    is_vpn: bool = False
    is_hosting: bool = False
    is_cdn: bool = False
    is_known_service: bool = False
    country_code: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "provider": self.provider,
            "status": self.status,
            "verdict": self.verdict,
            "risk_score": self.risk_score,
            "confidence": self.confidence,
            "malicious_signal": self.malicious_signal,
            "suspicious_signal": self.suspicious_signal,
            "informational_signal": self.informational_signal,
            "report_count": self.report_count,
            "distinct_reporter_count": self.distinct_reporter_count,
            "classification": self.classification,
            "is_tor": self.is_tor,
            "is_vpn": self.is_vpn,
            "is_hosting": self.is_hosting,
            "is_cdn": self.is_cdn,
            "is_known_service": self.is_known_service,
            "country_code": self.country_code,
            "checked_at": self.checked_at,
            "expires_at": self.expires_at,
            "cached": self.cached,
            "error": self.error,
            "summary": self.summary,
            "details": self.details,
        }


@dataclass(frozen=True)
class ReputationObservation:
    ip: str
    observed_at: int
    observation_source: str = "unknown"
    direction: str = "unknown"
    local_address: str = ""
    local_port: int | None = None
    remote_port: int | None = None
    protocol: str = ""
    service_id: str = ""
    service_name: str = ""
    process_name: str = ""
    hostname: str = ""
    request_method: str = ""
    request_path_class: str = ""
    request_category: str = ""
    request_status: int | None = None
    protection_event_present: bool = False
    snapshot_reference: str = ""
    details: dict[str, Any] | None = None

    def normalized(self) -> ReputationObservation:
        address = normalize_public_ip(self.ip)
        source = self.observation_source if self.observation_source in OBSERVATION_SOURCES else "unknown"
        direction = self.direction if self.direction in OBSERVATION_DIRECTIONS else "unknown"
        return ReputationObservation(
            ip=address,
            observed_at=max(1, int(self.observed_at or time.time())),
            observation_source=source,
            direction=direction,
            local_address=_safe_text(self.local_address, 128),
            local_port=_safe_port(self.local_port),
            remote_port=_safe_port(self.remote_port),
            protocol=_safe_text(self.protocol, 16).lower(),
            service_id=_safe_text(self.service_id, 120),
            service_name=_safe_text(self.service_name, 160),
            process_name=_safe_text(self.process_name, 160),
            hostname=_safe_hostname(self.hostname),
            request_method=_safe_text(self.request_method, 16).upper(),
            request_path_class=classify_request_path(self.request_path_class),
            request_category=_safe_text(self.request_category, 120),
            request_status=_safe_status(self.request_status),
            protection_event_present=bool(self.protection_event_present),
            snapshot_reference=_safe_text(self.snapshot_reference, 240),
            details=sanitize_details(self.details or {}),
        )

    def eligibility(self) -> tuple[str, bool, str]:
        if self.direction == "internal":
            return "internal_address", False, "Internal or loopback addresses are informational only"
        if self.observation_source == "manual_query" or self.direction == "manual":
            return "manual_lookup", False, "Manual lookup is informational until correlated with inbound activity"
        if self.observation_source == "protection_event" or self.protection_event_present:
            return "inbound_client", True, "Local protection evidence is present"
        if self.direction == "inbound":
            if self.local_port or self.service_id or self.service_name or self.observation_source == "caddy_request":
                return "inbound_client", True, "Inbound client reached a configured or observed local service"
            return "inbound_client", False, "Inbound direction is known but local service context is incomplete"
        if self.direction == "outbound":
            return "outbound_dependency", False, "Outbound dependencies are never enforcement eligible"
        return "unknown_context", False, "Insufficient observation context"

    def to_dict(self) -> dict[str, Any]:
        relevance, eligible, reason = self.eligibility()
        return {
            "ip": self.ip,
            "observed_at": self.observed_at,
            "observation_source": self.observation_source,
            "direction": self.direction,
            "local_address": self.local_address,
            "local_port": self.local_port,
            "remote_port": self.remote_port,
            "protocol": self.protocol,
            "service_id": self.service_id,
            "service_name": self.service_name,
            "process_name": self.process_name,
            "hostname": self.hostname,
            "request_method": self.request_method,
            "request_path_class": self.request_path_class,
            "request_category": self.request_category,
            "request_status": self.request_status,
            "protection_event_present": self.protection_event_present,
            "snapshot_reference": self.snapshot_reference,
            "details": self.details or {},
            "security_relevance": relevance,
            "enforcement_eligible": eligible,
            "eligibility_reason": reason,
        }


class ReputationStorage:
    def __init__(self, path: str | Path):
        self.path = Path(path)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.path, timeout=10.0)
        connection.row_factory = sqlite3.Row
        journal_mode = str(connection.execute("PRAGMA journal_mode").fetchone()[0]).lower()
        if journal_mode != "wal":
            connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=10000")
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    @staticmethod
    def _columns(connection: sqlite3.Connection, table: str) -> set[str]:
        return {str(row["name"]) for row in connection.execute(f"PRAGMA table_info({table})").fetchall()}

    @classmethod
    def _ensure_columns(cls, connection: sqlite3.Connection, table: str, columns: dict[str, str]) -> None:
        existing = cls._columns(connection, table)
        for name, declaration in columns.items():
            if name not in existing:
                connection.execute(f"ALTER TABLE {table} ADD COLUMN {name} {declaration}")

    def initialize(self) -> None:
        with self._connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS reputation_ips (
                    ip TEXT PRIMARY KEY,
                    first_seen INTEGER NOT NULL,
                    last_seen INTEGER NOT NULL,
                    first_observed INTEGER NOT NULL DEFAULT 0,
                    last_observed INTEGER NOT NULL DEFAULT 0,
                    observation_count INTEGER NOT NULL DEFAULT 0,
                    last_checked INTEGER NOT NULL DEFAULT 0,
                    score INTEGER,
                    reputation_risk INTEGER,
                    verdict TEXT NOT NULL DEFAULT 'unrated',
                    summary TEXT NOT NULL DEFAULT '',
                    provider_count INTEGER NOT NULL DEFAULT 0,
                    malicious_count INTEGER NOT NULL DEFAULT 0,
                    suspicious_count INTEGER NOT NULL DEFAULT 0,
                    error_count INTEGER NOT NULL DEFAULT 0,
                    address_family TEXT NOT NULL DEFAULT '',
                    security_relevance TEXT NOT NULL DEFAULT 'unknown_context',
                    enforcement_eligible INTEGER NOT NULL DEFAULT 0,
                    eligibility_reason TEXT NOT NULL DEFAULT 'Legacy R12 record without observation provenance',
                    details_json TEXT NOT NULL DEFAULT '{}'
                );
                CREATE INDEX IF NOT EXISTS idx_reputation_ips_last_seen ON reputation_ips(last_seen DESC);
                CREATE INDEX IF NOT EXISTS idx_reputation_ips_score ON reputation_ips(score ASC, last_seen DESC);

                CREATE TABLE IF NOT EXISTS reputation_provider_results (
                    ip TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    checked_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    risk_score INTEGER,
                    confidence INTEGER,
                    malicious_signal INTEGER NOT NULL DEFAULT 0,
                    suspicious_signal INTEGER NOT NULL DEFAULT 0,
                    informational_signal INTEGER NOT NULL DEFAULT 0,
                    report_count INTEGER,
                    distinct_reporter_count INTEGER,
                    classification TEXT NOT NULL DEFAULT '',
                    is_tor INTEGER NOT NULL DEFAULT 0,
                    is_vpn INTEGER NOT NULL DEFAULT 0,
                    is_hosting INTEGER NOT NULL DEFAULT 0,
                    is_cdn INTEGER NOT NULL DEFAULT 0,
                    is_known_service INTEGER NOT NULL DEFAULT 0,
                    country_code TEXT NOT NULL DEFAULT '',
                    address_family TEXT NOT NULL DEFAULT '',
                    summary TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    error TEXT NOT NULL DEFAULT '',
                    PRIMARY KEY(ip, provider),
                    FOREIGN KEY(ip) REFERENCES reputation_ips(ip) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_reputation_provider_expiry
                    ON reputation_provider_results(provider, expires_at);
                CREATE INDEX IF NOT EXISTS idx_reputation_provider_checked
                    ON reputation_provider_results(provider, checked_at DESC);

                CREATE TABLE IF NOT EXISTS reputation_provider_queries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    provider TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    address_family TEXT NOT NULL DEFAULT '',
                    queried_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_reputation_provider_queries_day
                    ON reputation_provider_queries(provider, queried_at DESC);

                CREATE TABLE IF NOT EXISTS reputation_observations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip TEXT NOT NULL,
                    observed_at INTEGER NOT NULL,
                    observation_source TEXT NOT NULL,
                    direction TEXT NOT NULL,
                    local_address TEXT,
                    local_port INTEGER,
                    remote_port INTEGER,
                    protocol TEXT,
                    service_id TEXT,
                    service_name TEXT,
                    process_name TEXT,
                    hostname TEXT,
                    request_method TEXT,
                    request_path_class TEXT,
                    request_category TEXT,
                    request_status INTEGER,
                    protection_event_present INTEGER NOT NULL DEFAULT 0,
                    snapshot_reference TEXT,
                    details_json TEXT NOT NULL DEFAULT '{}',
                    FOREIGN KEY(ip) REFERENCES reputation_ips(ip) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_reputation_observations_ip
                    ON reputation_observations(ip, observed_at DESC);
                CREATE INDEX IF NOT EXISTS idx_reputation_observations_observed
                    ON reputation_observations(observed_at DESC);
                CREATE INDEX IF NOT EXISTS idx_reputation_observations_source
                    ON reputation_observations(observation_source, observed_at DESC);
                CREATE INDEX IF NOT EXISTS idx_reputation_observations_direction
                    ON reputation_observations(direction, observed_at DESC);
                CREATE INDEX IF NOT EXISTS idx_reputation_observations_service
                    ON reputation_observations(service_id, observed_at DESC);
                CREATE INDEX IF NOT EXISTS idx_reputation_observations_local_port
                    ON reputation_observations(local_port, observed_at DESC);
                CREATE UNIQUE INDEX IF NOT EXISTS idx_reputation_observations_snapshot_unique
                    ON reputation_observations(ip, observation_source, snapshot_reference)
                    WHERE snapshot_reference IS NOT NULL AND snapshot_reference <> '';

                CREATE TABLE IF NOT EXISTS reputation_lookup_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    provider TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    address_family TEXT NOT NULL,
                    event_at INTEGER NOT NULL,
                    outcome TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_reputation_lookup_events_time
                    ON reputation_lookup_events(event_at DESC, outcome, provider);
                """
            )
            self._ensure_columns(
                connection,
                "reputation_ips",
                {
                    "first_observed": "INTEGER NOT NULL DEFAULT 0",
                    "last_observed": "INTEGER NOT NULL DEFAULT 0",
                    "observation_count": "INTEGER NOT NULL DEFAULT 0",
                    "reputation_risk": "INTEGER",
                    "address_family": "TEXT NOT NULL DEFAULT ''",
                    "security_relevance": "TEXT NOT NULL DEFAULT 'unknown_context'",
                    "enforcement_eligible": "INTEGER NOT NULL DEFAULT 0",
                    "eligibility_reason": "TEXT NOT NULL DEFAULT 'Legacy R12 record without observation provenance'",
                },
            )
            self._ensure_columns(
                connection,
                "reputation_provider_results",
                {
                    "confidence": "INTEGER",
                    "malicious_signal": "INTEGER NOT NULL DEFAULT 0",
                    "suspicious_signal": "INTEGER NOT NULL DEFAULT 0",
                    "informational_signal": "INTEGER NOT NULL DEFAULT 0",
                    "report_count": "INTEGER",
                    "distinct_reporter_count": "INTEGER",
                    "classification": "TEXT NOT NULL DEFAULT ''",
                    "is_tor": "INTEGER NOT NULL DEFAULT 0",
                    "is_vpn": "INTEGER NOT NULL DEFAULT 0",
                    "is_hosting": "INTEGER NOT NULL DEFAULT 0",
                    "is_cdn": "INTEGER NOT NULL DEFAULT 0",
                    "is_known_service": "INTEGER NOT NULL DEFAULT 0",
                    "country_code": "TEXT NOT NULL DEFAULT ''",
                    "address_family": "TEXT NOT NULL DEFAULT ''",
                },
            )
            self._ensure_columns(
                connection,
                "reputation_provider_queries",
                {"address_family": "TEXT NOT NULL DEFAULT ''"},
            )
            connection.executescript(
                """
                CREATE INDEX IF NOT EXISTS idx_reputation_ips_last_observed
                    ON reputation_ips(last_observed DESC);
                CREATE INDEX IF NOT EXISTS idx_reputation_ips_eligibility
                    ON reputation_ips(enforcement_eligible, security_relevance, last_observed DESC);
                CREATE INDEX IF NOT EXISTS idx_reputation_provider_status_family
                    ON reputation_provider_results(status, address_family, provider);
                """
            )
            rows = connection.execute("SELECT ip FROM reputation_ips WHERE address_family = ''").fetchall()
            for row in rows:
                ip = str(row["ip"])
                connection.execute(
                    "UPDATE reputation_ips SET address_family = ? WHERE ip = ?",
                    (_address_family(ip), ip),
                )
            provider_rows = connection.execute(
                "SELECT ip, provider FROM reputation_provider_results WHERE address_family = ''"
            ).fetchall()
            for row in provider_rows:
                ip = str(row["ip"])
                connection.execute(
                    "UPDATE reputation_provider_results SET address_family = ? WHERE ip = ? AND provider = ?",
                    (_address_family(ip), ip, str(row["provider"])),
                )
            query_rows = connection.execute(
                "SELECT id, ip FROM reputation_provider_queries WHERE address_family = ''"
            ).fetchall()
            for row in query_rows:
                ip = str(row["ip"])
                connection.execute(
                    "UPDATE reputation_provider_queries SET address_family = ? WHERE id = ?",
                    (_address_family(ip), int(row["id"])),
                )
            connection.execute(
                """
                INSERT OR IGNORE INTO reputation_observations(
                    ip, observed_at, observation_source, direction,
                    protection_event_present, snapshot_reference, details_json
                )
                SELECT ip,
                       CASE WHEN first_observed > 0 THEN first_observed ELSE first_seen END,
                       'legacy_r12', 'unknown', 0, 'legacy-r12',
                       '{"migration":"R12 record had no durable observation provenance"}'
                FROM reputation_ips
                """
            )
            connection.execute(
                """
                UPDATE reputation_ips
                SET security_relevance = 'unknown_context',
                    enforcement_eligible = 0,
                    eligibility_reason = 'Legacy R12 record without observation provenance'
                WHERE eligibility_reason = '' OR eligibility_reason IS NULL
                """
            )

    def ensure_ips(self, ips: list[str] | tuple[str, ...] | set[str], now: int | None = None) -> int:
        timestamp = int(now or time.time())
        unique = sorted(set(ips))
        if not unique:
            return 0
        with self._connect() as connection:
            connection.executemany(
                """
                INSERT INTO reputation_ips(ip, first_seen, last_seen, address_family)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET last_seen = excluded.last_seen
                """,
                [(ip, timestamp, timestamp, _address_family(ip)) for ip in unique],
            )
        return len(unique)

    def touch_ips(self, ips: list[str] | tuple[str, ...] | set[str], now: int | None = None) -> int:
        timestamp = int(now or time.time())
        count = 0
        for ip in sorted(set(ips)):
            observation = ReputationObservation(
                ip=ip,
                observed_at=timestamp,
                observation_source="unknown",
                direction="unknown",
                snapshot_reference=f"legacy-touch:{timestamp // 60}:{ip}",
            )
            self.record_observation(observation)
            count += 1
        return count

    def record_observation(self, observation: ReputationObservation) -> bool:
        item = observation.normalized()
        relevance, eligible, reason = item.eligibility()
        details_json = json.dumps(item.details or {}, separators=(",", ":"), sort_keys=True)
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO reputation_ips(
                    ip, first_seen, last_seen, first_observed, last_observed,
                    observation_count, address_family, security_relevance,
                    enforcement_eligible, eligibility_reason
                ) VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    last_seen = MAX(reputation_ips.last_seen, excluded.last_seen),
                    address_family = excluded.address_family
                """,
                (
                    item.ip, item.observed_at, item.observed_at,
                    item.observed_at, item.observed_at, _address_family(item.ip),
                    relevance, int(eligible), reason,
                ),
            )
            cursor = connection.execute(
                """
                INSERT OR IGNORE INTO reputation_observations(
                    ip, observed_at, observation_source, direction, local_address,
                    local_port, remote_port, protocol, service_id, service_name,
                    process_name, hostname, request_method, request_path_class,
                    request_category, request_status, protection_event_present,
                    snapshot_reference, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    item.ip, item.observed_at, item.observation_source, item.direction,
                    item.local_address or None, item.local_port, item.remote_port,
                    item.protocol or None, item.service_id or None, item.service_name or None,
                    item.process_name or None, item.hostname or None, item.request_method or None,
                    item.request_path_class or None, item.request_category or None,
                    item.request_status, int(item.protection_event_present),
                    item.snapshot_reference or None, details_json,
                ),
            )
            inserted = bool(cursor.rowcount)
            increment = 1 if inserted and item.direction != "manual" else 0
            connection.execute(
                """
                UPDATE reputation_ips SET
                    last_seen = MAX(last_seen, ?),
                    first_observed = CASE WHEN first_observed = 0 THEN ? ELSE MIN(first_observed, ?) END,
                    last_observed = MAX(last_observed, ?),
                    observation_count = observation_count + ?,
                    security_relevance = CASE
                        WHEN enforcement_eligible = 1 THEN security_relevance
                        WHEN ? = 1 THEN ?
                        WHEN security_relevance = 'inbound_client' THEN security_relevance
                        WHEN ? = 'inbound_client' THEN ?
                        WHEN security_relevance = 'outbound_dependency' THEN security_relevance
                        ELSE ?
                    END,
                    enforcement_eligible = MAX(enforcement_eligible, ?),
                    eligibility_reason = CASE
                        WHEN enforcement_eligible = 1 THEN eligibility_reason
                        WHEN ? = 1 THEN ?
                        WHEN ? = 'inbound_client' THEN ?
                        WHEN security_relevance = 'outbound_dependency' THEN eligibility_reason
                        ELSE ?
                    END
                WHERE ip = ?
                """,
                (
                    item.observed_at, item.observed_at, item.observed_at, item.observed_at,
                    increment,
                    int(eligible), relevance,
                    relevance, relevance,
                    relevance,
                    int(eligible),
                    int(eligible), reason,
                    relevance, reason,
                    reason,
                    item.ip,
                ),
            )
        return inserted

    def provider_result(self, ip: str, provider: str) -> ProviderResult | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM reputation_provider_results WHERE ip = ? AND provider = ?",
                (ip, provider),
            ).fetchone()
        return _provider_result_from_row(row) if row is not None else None

    def save_provider_result(self, result: ProviderResult) -> None:
        self.ensure_ips([result.ip], now=result.checked_at)
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO reputation_provider_results(
                    ip, provider, checked_at, expires_at, status, verdict,
                    risk_score, confidence, malicious_signal, suspicious_signal,
                    informational_signal, report_count, distinct_reporter_count,
                    classification, is_tor, is_vpn, is_hosting, is_cdn,
                    is_known_service, country_code, address_family, summary,
                    details_json, error
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ip, provider) DO UPDATE SET
                    checked_at = excluded.checked_at,
                    expires_at = excluded.expires_at,
                    status = excluded.status,
                    verdict = excluded.verdict,
                    risk_score = excluded.risk_score,
                    confidence = excluded.confidence,
                    malicious_signal = excluded.malicious_signal,
                    suspicious_signal = excluded.suspicious_signal,
                    informational_signal = excluded.informational_signal,
                    report_count = excluded.report_count,
                    distinct_reporter_count = excluded.distinct_reporter_count,
                    classification = excluded.classification,
                    is_tor = excluded.is_tor,
                    is_vpn = excluded.is_vpn,
                    is_hosting = excluded.is_hosting,
                    is_cdn = excluded.is_cdn,
                    is_known_service = excluded.is_known_service,
                    country_code = excluded.country_code,
                    address_family = excluded.address_family,
                    summary = excluded.summary,
                    details_json = excluded.details_json,
                    error = excluded.error
                """,
                (
                    result.ip,
                    result.provider,
                    result.checked_at,
                    result.expires_at,
                    result.status,
                    result.verdict,
                    result.risk_score,
                    result.confidence,
                    int(result.malicious_signal),
                    int(result.suspicious_signal),
                    int(result.informational_signal),
                    result.report_count,
                    result.distinct_reporter_count,
                    result.classification,
                    int(result.is_tor),
                    int(result.is_vpn),
                    int(result.is_hosting),
                    int(result.is_cdn),
                    int(result.is_known_service),
                    result.country_code,
                    _address_family(result.ip),
                    result.summary,
                    json.dumps(sanitize_details(result.details), separators=(",", ":"), sort_keys=True),
                    result.error[:240],
                ),
            )

    def save_aggregate(self, ip: str, payload: dict[str, Any], now: int | None = None) -> None:
        timestamp = int(now or time.time())
        score = payload.get("reputation_score", payload.get("score"))
        risk = payload.get("reputation_risk")
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO reputation_ips(
                    ip, first_seen, last_seen, last_checked, score, reputation_risk,
                    verdict, summary, provider_count, malicious_count,
                    suspicious_count, error_count, address_family, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    last_checked = excluded.last_checked,
                    score = excluded.score,
                    reputation_risk = excluded.reputation_risk,
                    verdict = excluded.verdict,
                    summary = excluded.summary,
                    provider_count = excluded.provider_count,
                    malicious_count = excluded.malicious_count,
                    suspicious_count = excluded.suspicious_count,
                    error_count = excluded.error_count,
                    address_family = excluded.address_family,
                    details_json = excluded.details_json
                """,
                (
                    ip,
                    timestamp,
                    timestamp,
                    timestamp,
                    score,
                    risk,
                    str(payload.get("verdict") or "unrated"),
                    str(payload.get("summary") or ""),
                    int(payload.get("provider_count") or 0),
                    int(payload.get("malicious_count") or 0),
                    int(payload.get("suspicious_count") or 0),
                    int(payload.get("error_count") or 0),
                    _address_family(ip),
                    json.dumps(payload, separators=(",", ":"), sort_keys=True),
                ),
            )

    def observation_context(self, ip: str, limit: int = 10) -> dict[str, Any]:
        safe_limit = max(1, min(50, int(limit)))
        with self._connect() as connection:
            counts = connection.execute(
                """
                SELECT direction, observation_source, COUNT(*) AS count
                FROM reputation_observations WHERE ip = ?
                GROUP BY direction, observation_source
                ORDER BY count DESC, direction, observation_source
                """,
                (ip,),
            ).fetchall()
            rows = connection.execute(
                """
                SELECT * FROM reputation_observations
                WHERE ip = ?
                ORDER BY
                    CASE direction WHEN 'inbound' THEN 0 WHEN 'outbound' THEN 1 WHEN 'manual' THEN 2 ELSE 3 END,
                    protection_event_present DESC,
                    observed_at DESC, id DESC
                LIMIT ?
                """,
                (ip, safe_limit),
            ).fetchall()
        recent = [_observation_row(row) for row in rows]
        primary = recent[0] if recent else None
        return {
            "primary": primary,
            "recent": recent,
            "contexts": [
                {
                    "direction": str(row["direction"]),
                    "observation_source": str(row["observation_source"]),
                    "count": int(row["count"]),
                }
                for row in counts
            ],
        }

    def local_evidence(self, ip: str) -> dict[str, Any]:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT
                    MAX(protection_event_present) AS protection,
                    SUM(CASE WHEN direction = 'inbound' THEN 1 ELSE 0 END) AS inbound,
                    SUM(CASE WHEN observation_source = 'caddy_request' THEN 1 ELSE 0 END) AS caddy
                FROM reputation_observations WHERE ip = ?
                """,
                (ip,),
            ).fetchone()
        return {
            "protection_event_present": bool(row and row["protection"]),
            "inbound_observations": int(row["inbound"] or 0) if row else 0,
            "caddy_observations": int(row["caddy"] or 0) if row else 0,
        }

    def get_ip(self, ip: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute("SELECT * FROM reputation_ips WHERE ip = ?", (ip,)).fetchone()
            providers = connection.execute(
                "SELECT * FROM reputation_provider_results WHERE ip = ? ORDER BY provider",
                (ip,),
            ).fetchall()
        if row is None:
            return None
        payload = _json_object(row["details_json"])
        score = None if row["score"] is None else int(row["score"])
        risk = None if row["reputation_risk"] is None else int(row["reputation_risk"])
        payload.update(
            {
                "ip": str(row["ip"]),
                "address_family": str(row["address_family"] or _address_family(str(row["ip"]))),
                "first_seen": int(row["first_seen"]),
                "last_seen": int(row["last_seen"]),
                "first_observed": int(row["first_observed"]),
                "last_observed": int(row["last_observed"]),
                "observation_count": int(row["observation_count"]),
                "last_checked": int(row["last_checked"]),
                "score": score,
                "reputation_score": score,
                "reputation_risk": risk,
                "score_direction": "100_is_best",
                "verdict": str(row["verdict"]),
                "summary": str(row["summary"]),
                "provider_count": int(row["provider_count"]),
                "malicious_count": int(row["malicious_count"]),
                "suspicious_count": int(row["suspicious_count"]),
                "error_count": int(row["error_count"]),
                "security_relevance": str(row["security_relevance"]),
                "enforcement_eligible": bool(row["enforcement_eligible"]),
                "eligibility_reason": str(row["eligibility_reason"]),
            }
        )
        payload["providers"] = [_provider_result_from_row(item).to_dict() for item in providers]
        context = self.observation_context(ip)
        payload["observation_context"] = context
        payload["primary_observation"] = context["primary"]
        payload["recent_observations"] = context["recent"]
        return payload

    def recent(self, limit: int = 25) -> list[dict[str, Any]]:
        safe_limit = max(1, min(250, int(limit)))
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT ip, first_seen, last_seen, last_checked, score, reputation_risk,
                       verdict, summary, first_observed, last_observed,
                       observation_count, provider_count, malicious_count,
                       suspicious_count, error_count, address_family,
                       security_relevance, enforcement_eligible, eligibility_reason
                FROM reputation_ips
                ORDER BY last_seen DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
        output: list[dict[str, Any]] = []
        for row in rows:
            score = None if row["score"] is None else int(row["score"])
            context = self.observation_context(str(row["ip"]), limit=5)
            output.append(
                {
                    "ip": str(row["ip"]),
                    "address_family": str(row["address_family"]),
                    "first_seen": int(row["first_seen"]),
                    "last_seen": int(row["last_seen"]),
                    "first_observed": int(row["first_observed"]),
                    "last_observed": int(row["last_observed"]),
                    "observation_count": int(row["observation_count"]),
                    "last_checked": int(row["last_checked"]),
                    "score": score,
                    "reputation_score": score,
                    "reputation_risk": None if row["reputation_risk"] is None else int(row["reputation_risk"]),
                    "score_direction": "100_is_best",
                    "verdict": str(row["verdict"]),
                    "summary": str(row["summary"]),
                    "provider_count": int(row["provider_count"]),
                    "malicious_count": int(row["malicious_count"]),
                    "suspicious_count": int(row["suspicious_count"]),
                    "error_count": int(row["error_count"]),
                    "security_relevance": str(row["security_relevance"]),
                    "enforcement_eligible": bool(row["enforcement_eligible"]),
                    "eligibility_reason": str(row["eligibility_reason"]),
                    "primary_observation": context["primary"],
                    "observation_contexts": context["contexts"],
                }
            )
        return output

    def reserve_query(self, provider: str, ip: str, queried_at: int, limit: int) -> bool:
        start_of_day = int(queried_at) // 86400 * 86400
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """
                SELECT COUNT(*) AS count FROM reputation_provider_queries
                WHERE provider = ? AND queried_at >= ?
                """,
                (provider, start_of_day),
            ).fetchone()
            if int(row["count"] if row else 0) >= max(1, int(limit)):
                return False
            connection.execute(
                "INSERT INTO reputation_provider_queries(provider, ip, address_family, queried_at) VALUES (?, ?, ?, ?)",
                (provider, ip, _address_family(ip), int(queried_at)),
            )
        return True

    def record_lookup_event(self, provider: str, ip: str, outcome: str, event_at: int | None = None) -> None:
        timestamp = int(event_at or time.time())
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO reputation_lookup_events(provider, ip, address_family, event_at, outcome)
                VALUES (?, ?, ?, ?, ?)
                """,
                (provider, ip, _address_family(ip), timestamp, _safe_text(outcome, 48)),
            )

    def has_query_ledger(self) -> bool:
        if not self.path.is_file():
            return False
        database_uri = self.path.absolute().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(database_uri, uri=True, timeout=10.0)) as connection:
            return connection.execute("PRAGMA table_info(reputation_provider_queries)").fetchone() is not None

    def query_count_since(self, provider: str, since: int) -> int:
        """Return the current UTC-day quota count for a provider.

        R13 retains the underlying query ledger for diagnostics and audit. The
        quota-facing count remains bounded to the current UTC day even when a
        caller passes an earlier timestamp, preserving the R12 daily-limit
        contract without deleting historical rows.
        """
        start_of_day = int(time.time()) // 86400 * 86400
        effective_since = max(int(since), start_of_day)
        with self._connect() as connection:
            row = connection.execute(
                "SELECT COUNT(*) AS count FROM reputation_provider_queries WHERE provider = ? AND queried_at >= ?",
                (provider, effective_since),
            ).fetchone()
        return int(row["count"] if row else 0)

    def query_history_count_since(self, provider: str, since: int) -> int:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT COUNT(*) AS count FROM reputation_provider_queries WHERE provider = ? AND queried_at >= ?",
                (provider, int(since)),
            ).fetchone()
        return int(row["count"] if row else 0)

    def cleanup(
        self,
        *,
        observation_retention_days: int,
        provider_query_retention_days: int,
        batch_size: int,
        now: int | None = None,
    ) -> dict[str, int]:
        timestamp = int(now or time.time())
        observation_cutoff = timestamp - max(1, int(observation_retention_days)) * 86400
        query_cutoff = timestamp - max(30, int(provider_query_retention_days)) * 86400
        batch = max(100, min(10000, int(batch_size)))
        with self._connect() as connection:
            before = connection.total_changes
            connection.execute(
                """
                DELETE FROM reputation_observations WHERE id IN (
                    SELECT id FROM reputation_observations
                    WHERE observed_at < ? AND observation_source <> 'legacy_r12'
                    ORDER BY observed_at ASC LIMIT ?
                )
                """,
                (observation_cutoff, batch),
            )
            observation_deleted = connection.total_changes - before
            before = connection.total_changes
            connection.execute(
                "DELETE FROM reputation_provider_queries WHERE queried_at < ?",
                (query_cutoff,),
            )
            queries_deleted = connection.total_changes - before
            before = connection.total_changes
            connection.execute(
                "DELETE FROM reputation_lookup_events WHERE event_at < ?",
                (query_cutoff,),
            )
            events_deleted = connection.total_changes - before
        return {
            "observations_deleted": observation_deleted,
            "provider_queries_deleted": queries_deleted,
            "lookup_events_deleted": events_deleted,
        }

    def diagnostics(self) -> dict[str, Any]:
        start_of_day = int(time.time()) // 86400 * 86400
        with self._connect() as connection:
            totals = connection.execute(
                """
                SELECT COUNT(*) AS ips,
                       SUM(CASE WHEN observation_count > 0 THEN 1 ELSE 0 END) AS observed,
                       SUM(CASE WHEN last_checked > 0 THEN 1 ELSE 0 END) AS checked,
                       SUM(CASE WHEN verdict IN ('high_risk', 'malicious') THEN 1 ELSE 0 END) AS elevated,
                       SUM(CASE WHEN enforcement_eligible = 1 THEN 1 ELSE 0 END) AS eligible,
                       SUM(CASE WHEN enforcement_eligible = 0 THEN 1 ELSE 0 END) AS informational,
                       MAX(last_checked) AS last_checked
                FROM reputation_ips
                """
            ).fetchone()
            directions = connection.execute(
                """
                SELECT direction, COUNT(DISTINCT ip) AS ips, COUNT(*) AS observations
                FROM reputation_observations GROUP BY direction
                """
            ).fetchall()
            provider_status = connection.execute(
                """
                SELECT provider, status, address_family, COUNT(*) AS count
                FROM reputation_provider_results
                GROUP BY provider, status, address_family
                ORDER BY provider, status, address_family
                """
            ).fetchall()
            query_rows = connection.execute(
                """
                SELECT provider, COUNT(*) AS count
                FROM reputation_provider_queries WHERE queried_at >= ?
                GROUP BY provider ORDER BY provider
                """,
                (start_of_day,),
            ).fetchall()
            lookup_rows = connection.execute(
                """
                SELECT outcome, COUNT(*) AS count
                FROM reputation_lookup_events WHERE event_at >= ?
                GROUP BY outcome ORDER BY outcome
                """,
                (start_of_day,),
            ).fetchall()
            ages = connection.execute(
                "SELECT MIN(observed_at) AS oldest, MAX(observed_at) AS newest FROM reputation_observations"
            ).fetchone()
            manual = connection.execute(
                "SELECT COUNT(*) AS count FROM reputation_observations WHERE observation_source = 'manual_query'"
            ).fetchone()
        by_direction = {
            str(row["direction"]): {
                "ips": int(row["ips"] or 0),
                "observations": int(row["observations"] or 0),
            }
            for row in directions
        }
        status_rows = [
            {
                "provider": str(row["provider"]),
                "status": str(row["status"]),
                "address_family": str(row["address_family"]),
                "count": int(row["count"]),
            }
            for row in provider_status
        ]
        lookup_counts = {str(row["outcome"]): int(row["count"]) for row in lookup_rows}
        return {
            "database_path": str(self.path),
            "database_size_bytes": self.path.stat().st_size if self.path.exists() else 0,
            "total_observed_ips": int(totals["observed"] or 0),
            "known_ips": int(totals["ips"] or 0),
            "checked_ips": int(totals["checked"] or 0),
            "elevated_ips": int(totals["elevated"] or 0),
            "inbound_ips": by_direction.get("inbound", {}).get("ips", 0),
            "outbound_ips": by_direction.get("outbound", {}).get("ips", 0),
            "unknown_direction_ips": by_direction.get("unknown", {}).get("ips", 0),
            "manual_queries": int(manual["count"] or 0),
            "provider_results": status_rows,
            "not_applicable_provider_checks": sum(row["count"] for row in status_rows if row["status"] == "not_applicable"),
            "provider_errors": sum(row["count"] for row in status_rows if row["status"] == "error"),
            "provider_query_counts_today": {str(row["provider"]): int(row["count"]) for row in query_rows},
            "cache_hits_today": lookup_counts.get("cached", 0),
            "cache_misses_today": lookup_counts.get("query_required", 0),
            "enforcement_eligible_ips": int(totals["eligible"] or 0),
            "informational_only_ips": int(totals["informational"] or 0),
            "oldest_observation": int(ages["oldest"] or 0),
            "newest_observation": int(ages["newest"] or 0),
            "last_checked": int(totals["last_checked"] or 0),
            "lookup_outcomes_today": lookup_counts,
            "direction_breakdown": by_direction,
        }

    def status(self, diagnostics: dict[str, Any] | None = None) -> dict[str, Any]:
        if diagnostics is None:
            diagnostics = self.diagnostics()
        providers: dict[str, dict[str, Any]] = {}
        for row in diagnostics["provider_results"]:
            entry = providers.setdefault(row["provider"], {"results": 0, "errors": 0, "not_applicable": 0})
            entry["results"] += row["count"]
            if row["status"] == "error":
                entry["errors"] += row["count"]
            if row["status"] == "not_applicable":
                entry["not_applicable"] += row["count"]
        return {
            "database_path": str(self.path),
            "known_ips": diagnostics["known_ips"],
            "observed_ips": diagnostics["total_observed_ips"],
            "checked_ips": diagnostics["checked_ips"],
            "elevated_ips": diagnostics["elevated_ips"],
            "last_checked": diagnostics["last_checked"],
            "providers": providers,
            "diagnostics": diagnostics,
        }


def _json_object(value: object) -> dict[str, Any]:
    try:
        parsed = json.loads(str(value or "{}"))
    except (TypeError, ValueError, json.JSONDecodeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _address_family(ip: str) -> str:
    try:
        return "ipv6" if ipaddress.ip_address(ip).version == 6 else "ipv4"
    except ValueError:
        return "unknown"


def normalize_public_ip(value: object) -> str:
    text = str(value or "").strip().split("%", 1)[0]
    try:
        address = ipaddress.ip_address(text)
    except ValueError as exc:
        raise ValueError("A valid IP address is required") from exc
    if not address.is_global:
        raise ValueError("Reputation queries require a public routable IP address")
    return address.compressed


def _safe_text(value: object, limit: int) -> str:
    return str(value or "").replace("\x00", "").strip()[:limit]


def _safe_port(value: object) -> int | None:
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 1 <= port <= 65535 else None


def _safe_status(value: object) -> int | None:
    try:
        status = int(value)
    except (TypeError, ValueError):
        return None
    return status if 100 <= status <= 599 else None


def _safe_hostname(value: object) -> str:
    host = _safe_text(value, 253).lower().rstrip(".")
    if ":" in host and not host.startswith("["):
        host = host.split(":", 1)[0]
    return host


def classify_request_path(value: object) -> str:
    raw = _safe_text(value, 2048)
    if not raw:
        return ""
    path = urllib.parse.urlsplit(raw).path or "/"
    parts = []
    for segment in path.split("/"):
        if not segment:
            continue
        parts.append(":id" if PATH_IDENTIFIER_RE.match(segment) else segment[:80])
        if len(parts) >= 4:
            break
    return "/" + "/".join(parts) if parts else "/"


def sanitize_details(value: object, *, depth: int = 0) -> dict[str, Any]:
    if depth > 3 or not isinstance(value, dict):
        return {}
    clean: dict[str, Any] = {}
    for raw_key, raw_value in value.items():
        key = _safe_text(raw_key, 80)
        if not key or SENSITIVE_KEY_RE.search(key):
            continue
        if isinstance(raw_value, dict):
            clean[key] = sanitize_details(raw_value, depth=depth + 1)
        elif isinstance(raw_value, list):
            items: list[Any] = []
            for item in raw_value[:50]:
                if isinstance(item, dict):
                    items.append(sanitize_details(item, depth=depth + 1))
                elif isinstance(item, (str, int, float, bool)) or item is None:
                    text = urllib.parse.urlsplit(item).path if isinstance(item, str) and "://" in item else item
                    items.append(text if not isinstance(text, str) else text[:240])
            clean[key] = items
        elif isinstance(raw_value, str):
            text = urllib.parse.urlsplit(raw_value).path if "://" in raw_value else raw_value
            clean[key] = text[:500]
        elif isinstance(raw_value, (int, float, bool)) or raw_value is None:
            clean[key] = raw_value
    return clean


def observed_public_ips(snapshot: dict[str, Any]) -> list[str]:
    return sorted({item.ip for item in observations_from_snapshot(snapshot)})


def _first_named(rows: object, key: str) -> str:
    if not isinstance(rows, list):
        return ""
    for row in rows:
        if isinstance(row, dict) and row.get(key):
            return _safe_text(row.get(key), 160)
    return ""


def _first_port(value: object) -> int | None:
    if isinstance(value, list) and value:
        return _safe_port(value[0])
    return _safe_port(value)


def _slug(value: object) -> str:
    text = re.sub(r"[^a-z0-9]+", "-", str(value or "").strip().lower()).strip("-")
    return text[:120]


def observations_from_snapshot(snapshot: dict[str, Any], now: int | None = None) -> list[ReputationObservation]:
    timestamp = int(now or snapshot.get("ts") or time.time())
    network = snapshot.get("network") if isinstance(snapshot.get("network"), dict) else {}
    connections = network.get("connections") if isinstance(network.get("connections"), dict) else {}
    active = connections.get("public_peers") if isinstance(connections.get("public_peers"), list) else []
    recent = connections.get("recent_public_peers") if isinstance(connections.get("recent_public_peers"), list) else []
    protection = connections.get("protection") if isinstance(connections.get("protection"), dict) else {}
    protection_ips = {
        str(row.get("ip"))
        for row in protection.get("recent_actions", [])
        if isinstance(row, dict) and row.get("ip")
    }
    rows: list[dict[str, Any]] = [row for row in active if isinstance(row, dict)]
    active_ips = {str(row.get("ip") or "") for row in rows}
    rows.extend(row for row in recent if isinstance(row, dict) and str(row.get("ip") or "") not in active_ips)
    observations: list[ReputationObservation] = []
    for peer in rows:
        try:
            ip = normalize_public_ip(peer.get("ip"))
        except ValueError:
            continue
        activity = peer.get("activity") if isinstance(peer.get("activity"), dict) else {}
        threat = activity.get("threat") if isinstance(activity.get("threat"), dict) else {}
        protection_present = ip in protection_ips or bool(threat.get("protection_rule") or threat.get("matched_rule"))
        peer_direction = str(peer.get("direction") or "unknown").lower()
        if peer_direction not in {"inbound", "outbound"}:
            peer_direction = "unknown"
        samples = peer.get("connection_samples") if isinstance(peer.get("connection_samples"), list) else []
        if not samples:
            samples = [
                {
                    "direction": peer_direction,
                    "local_address": "",
                    "local_port": _first_port(peer.get("local_ports")),
                    "remote_port": _first_port(peer.get("remote_ports")),
                    "protocol": "tcp",
                    "process_name": _first_named(peer.get("processes"), "name"),
                    "service_name": _first_named(peer.get("services"), "name"),
                }
            ]
        for index, sample in enumerate(samples[:12]):
            if not isinstance(sample, dict):
                continue
            direction = str(sample.get("direction") or peer_direction or "unknown").lower()
            if direction not in OBSERVATION_DIRECTIONS:
                direction = "unknown"
            service_name = _safe_text(sample.get("service_name") or _first_named(peer.get("services"), "name"), 160)
            observed_at = int(peer.get("last_seen_ts") or timestamp)
            bucket = observed_at // 60
            reference = (
                f"network:{bucket}:{ip}:{direction}:"
                f"{_safe_port(sample.get('local_port')) or 0}:{_safe_port(sample.get('remote_port')) or 0}:{index}"
            )
            observations.append(
                ReputationObservation(
                    ip=ip,
                    observed_at=observed_at,
                    observation_source="network_snapshot",
                    direction=direction,
                    local_address=_safe_text(sample.get("local_address"), 128),
                    local_port=_safe_port(sample.get("local_port")),
                    remote_port=_safe_port(sample.get("remote_port")),
                    protocol=_safe_text(sample.get("protocol") or "tcp", 16),
                    service_id=_slug(service_name),
                    service_name=service_name,
                    process_name=_safe_text(sample.get("process_name"), 160),
                    protection_event_present=protection_present,
                    snapshot_reference=reference,
                    details={
                        "connections": int(peer.get("connections") or 0),
                        "active": bool(peer.get("active")),
                    },
                )
            )
        if activity:
            kind = str(activity.get("kind") or "")
            source = "plex_activity" if kind.startswith("plex") else "caddy_request"
            category = str(threat.get("category") or threat.get("primary_category") or kind)
            activity_ts = int(activity.get("ts") or timestamp)
            local_port = _first_port(peer.get("local_ports"))
            observations.append(
                ReputationObservation(
                    ip=ip,
                    observed_at=activity_ts,
                    observation_source=source,
                    direction="inbound",
                    local_port=_safe_port(local_port),
                    remote_port=_first_port(peer.get("remote_ports")),
                    protocol="tcp",
                    service_id=_slug(activity.get("site") or activity.get("label") or kind),
                    service_name=_safe_text(activity.get("label") or activity.get("site") or kind, 160),
                    process_name="caddy",
                    hostname=_safe_hostname(activity.get("host")),
                    request_method=_safe_text(activity.get("method"), 16),
                    request_path_class=classify_request_path(activity.get("path")),
                    request_category=_safe_text(category, 120),
                    request_status=_safe_status(activity.get("status")),
                    protection_event_present=protection_present,
                    snapshot_reference=f"caddy:{activity_ts}:{ip}:{_slug(activity.get('site'))}",
                    details={"activity_kind": kind, "threat_severity": threat.get("severity")},
                )
            )
        if ip in protection_ips and not activity:
            observations.append(
                ReputationObservation(
                    ip=ip,
                    observed_at=timestamp,
                    observation_source="protection_event",
                    direction="inbound" if peer_direction == "inbound" else "unknown",
                    local_port=_first_port(peer.get("local_ports")),
                    remote_port=_first_port(peer.get("remote_ports")),
                    protection_event_present=True,
                    snapshot_reference=f"protection:{timestamp // 60}:{ip}",
                )
            )
    return observations


def _http_json(
    url: str,
    headers: dict[str, str],
    timeout: float,
    *,
    maximum_bytes: int = 1_000_000,
) -> tuple[int, dict[str, Any]]:
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": "EdgeWatch/0.6.0-R6",
            "Connection": "close",
            **headers,
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # nosec B310
            payload = response.read(maximum_bytes)
            parsed = json.loads(payload.decode("utf-8", errors="replace") or "{}")
            return int(response.status), parsed if isinstance(parsed, dict) else {}
    except urllib.error.HTTPError as exc:
        body = exc.read(maximum_bytes)
        try:
            parsed = json.loads(body.decode("utf-8", errors="replace") or "{}")
        except (ValueError, json.JSONDecodeError):
            parsed = {}
        return int(exc.code), parsed if isinstance(parsed, dict) else {}


Transport = Callable[[str, dict[str, str], float], tuple[int, dict[str, Any]]]


class ReputationEngine:
    def __init__(
        self,
        config: ReputationConfig,
        secrets: ReputationSecrets,
        storage: ReputationStorage,
        transport: Transport | None = None,
        initialize_storage: bool = True,
    ):
        self.config = config
        self.secrets = secrets
        self.storage = storage
        self.transport = transport or _http_json
        if initialize_storage:
            self.storage.initialize()

    def provider_configuration(self) -> dict[str, ReputationProviderConfig]:
        return {
            "abuseipdb": self.config.abuseipdb,
            "greynoise": self.config.greynoise,
            "spamhaus": self.config.spamhaus,
            "virustotal": self.config.virustotal,
        }

    def provider_key(self, provider: str) -> str:
        return {
            "abuseipdb": self.secrets.abuseipdb_api_key,
            "greynoise": self.secrets.greynoise_api_key,
            "spamhaus": self.secrets.spamhaus_dqs_key,
            "virustotal": self.secrets.virustotal_api_key,
        }[provider]

    @staticmethod
    def provider_requires_key(provider: str) -> bool:
        return PROVIDER_CAPABILITIES[provider].requires_api_key

    def provider_eligibility(
        self,
        provider: str,
        ip: object,
        *,
        force: bool = False,
        now: int | None = None,
    ) -> dict[str, Any]:
        if provider not in PROVIDERS:
            raise ValueError("Unsupported reputation provider")
        address = normalize_public_ip(ip)
        family = _address_family(address)
        timestamp = int(now or time.time())
        configuration = self.provider_configuration()[provider]
        capability = PROVIDER_CAPABILITIES[provider]
        if not configuration.enabled:
            eligibility_state = "disabled"
            state = "disabled"
        elif (family == "ipv4" and not capability.supports_ipv4) or (family == "ipv6" and not capability.supports_ipv6):
            eligibility_state = "not_applicable"
            state = "not_applicable"
        elif capability.requires_api_key and not self.provider_key(provider):
            eligibility_state = "not_configured"
            state = "not_configured"
        else:
            eligibility_state = "eligible"
            cached = self.storage.provider_result(address, provider)
            effective_force = bool(force and capability.supports_forced_refresh)
            if cached is not None and cached.expires_at > timestamp and not effective_force:
                state = "cached"
            else:
                start_of_day = timestamp // 86400 * 86400
                if self.storage.query_count_since(provider, start_of_day) >= max(
                    1, int(configuration.daily_query_limit)
                ):
                    state = "rate_limited"
                else:
                    state = "query_required"
        return {
            "provider": provider,
            "ip": address,
            "address_family": family,
            "eligibility": eligibility_state,
            "state": state,
            "capability": capability.to_dict(),
        }

    def status(
        self,
        recent_limit: int = 25,
        *,
        include_history: bool = True,
    ) -> dict[str, Any]:
        provider_status: dict[str, Any] = {}
        has_query_ledger = self.storage.has_query_ledger()
        start_of_day = int(time.time()) // 86400 * 86400
        for name, provider in self.provider_configuration().items():
            capability = PROVIDER_CAPABILITIES[name]
            key = self.provider_key(name)
            provider_status[name] = {
                "enabled": bool(provider.enabled),
                "configured": bool(key) or not capability.requires_api_key,
                "credential_configured": bool(key),
                "credential_required": capability.requires_api_key,
                "daily_query_limit": int(provider.daily_query_limit),
                "queries_today": (
                    self.storage.query_count_since(name, start_of_day) if has_query_ledger else 0
                ),
                "capabilities": capability.to_dict(),
            }
        if include_history and has_query_ledger:
            diagnostics = self.storage.diagnostics()
            diagnostics["observation_retention_days"] = int(self.config.observation_retention_days)
            diagnostics["provider_query_retention_days"] = int(self.config.provider_query_retention_days)
            storage_status = self.storage.status(diagnostics)
            recent = self.storage.recent(recent_limit)
        else:
            diagnostics = {}
            storage_status = {
                "database_path": str(self.storage.path),
                "database_size_bytes": self.storage.path.stat().st_size if self.storage.path.exists() else 0,
            }
            recent = []
        return {
            "enabled": bool(self.config.enabled),
            "mode": "observe_only",
            "enforcement_enabled": False,
            "cache_seconds": int(self.config.cache_seconds),
            "error_cache_seconds": int(self.config.error_cache_seconds),
            "lookup_timeout_seconds": float(self.config.lookup_timeout_seconds),
            "queue_limit": int(self.config.queue_limit),
            "observation_retention_days": int(self.config.observation_retention_days),
            "provider_query_retention_days": int(self.config.provider_query_retention_days),
            "provider_status": provider_status,
            "storage": storage_status,
            "diagnostics": diagnostics,
            "recent": recent,
            "score_direction": "100_is_best",
            "risk_direction": "100_is_worst",
        }

    def needs_enrichment(self, ip: object, now: int | None = None) -> bool:
        address = normalize_public_ip(ip)
        for name in PROVIDERS:
            decision = self.provider_eligibility(name, address, now=now)
            if decision["state"] == "query_required":
                return True
        return False

    def query_ip(
        self,
        ip: object,
        *,
        force: bool = False,
        providers: list[str] | tuple[str, ...] | None = None,
        record_manual: bool = True,
    ) -> dict[str, Any]:
        address = normalize_public_ip(ip)
        now = int(time.time())
        if record_manual:
            self.storage.record_observation(
                ReputationObservation(
                    ip=address,
                    observed_at=now,
                    observation_source="manual_query",
                    direction="manual",
                    snapshot_reference=f"manual:{now}:{address}",
                )
            )
        else:
            self.storage.ensure_ips([address], now=now)
        requested_source = PROVIDERS if providers is None else providers
        requested = list(dict.fromkeys(name for name in requested_source if name in PROVIDERS))
        if not requested:
            raise ValueError("At least one supported reputation provider is required")
        configured = self.provider_configuration()
        results: dict[str, ProviderResult] = {}
        to_query: list[str] = []

        for name in requested:
            decision = self.provider_eligibility(name, address, force=force, now=now)
            state = decision["state"]
            self.storage.record_lookup_event(name, address, state, now)
            if state == "disabled":
                results[name] = ProviderResult(
                    address, name, now, now + self.config.error_cache_seconds,
                    "disabled", "unknown", None, "Provider is disabled", {},
                )
                continue
            if state == "not_configured":
                results[name] = ProviderResult(
                    address, name, now, now + self.config.error_cache_seconds,
                    "not_configured", "unknown", None,
                    "Required provider credential is not configured", {},
                )
                continue
            if state == "not_applicable":
                result = self.storage.provider_result(address, name)
                if result is None or result.status != "not_applicable":
                    result = ProviderResult(
                        address, name, now, now + self.config.cache_seconds,
                        "not_applicable", "unknown", None,
                        f"Provider does not support {'IPv4' if _address_family(address) == 'ipv4' else 'IPv6'} lookups", {},
                    )
                    self.storage.save_provider_result(result)
                results[name] = result
                continue
            if state == "cached":
                cached = self.storage.provider_result(address, name)
                if cached is not None:
                    results[name] = cached
                continue
            if state == "rate_limited":
                results[name] = ProviderResult(
                    address, name, now, now + self.config.error_cache_seconds,
                    "rate_limited", "unknown", None,
                    "EdgeWatch local daily query safety limit reached",
                    {"daily_query_limit": configured[name].daily_query_limit},
                )
                continue
            provider = configured[name]
            if not self.storage.reserve_query(name, address, now, provider.daily_query_limit):
                self.storage.record_lookup_event(name, address, "rate_limited", now)
                results[name] = ProviderResult(
                    address, name, now, now + self.config.error_cache_seconds,
                    "rate_limited", "unknown", None,
                    "EdgeWatch local daily query safety limit reached",
                    {"daily_query_limit": provider.daily_query_limit},
                )
                continue
            to_query.append(name)

        if to_query:
            with ThreadPoolExecutor(
                max_workers=min(4, len(to_query)),
                thread_name_prefix="edgewatch-reputation",
            ) as pool:
                futures = {pool.submit(self._query_provider, name, address, now): name for name in to_query}
                for future in as_completed(futures):
                    name = futures[future]
                    try:
                        result = future.result()
                    except Exception as exc:
                        result = self._error_result(address, name, now, str(exc))
                    self.storage.save_provider_result(result)
                    results[name] = result

        aggregate_results = dict(results)
        for name, provider in configured.items():
            if name in aggregate_results or not provider.enabled:
                continue
            cached = self.storage.provider_result(address, name)
            if cached is not None:
                aggregate_results[name] = cached

        aggregate = self._aggregate(address, aggregate_results)
        self.storage.save_aggregate(address, aggregate, now=now)
        stored = self.storage.get_ip(address) or {}
        stored.update(aggregate)
        stored["requested_providers"] = requested
        stored["observe_only"] = True
        stored["enforcement_enabled"] = False
        return stored

    def _query_provider(self, provider: str, ip: str, now: int) -> ProviderResult:
        try:
            if provider == "abuseipdb":
                return self._query_abuseipdb(ip, now)
            if provider == "greynoise":
                return self._query_greynoise(ip, now)
            if provider == "spamhaus":
                return self._query_spamhaus(ip, now)
            if provider == "virustotal":
                return self._query_virustotal(ip, now)
            raise ValueError("Unsupported reputation provider")
        except Exception as exc:
            return self._error_result(ip, provider, now, str(exc))

    def _error_result(self, ip: str, provider: str, now: int, detail: str) -> ProviderResult:
        return ProviderResult(
            ip, provider, now, now + self.config.error_cache_seconds,
            "error", "unknown", None, "Provider lookup failed", {}, detail[:240],
        )

    def _query_abuseipdb(self, ip: str, now: int) -> ProviderResult:
        provider = self.config.abuseipdb
        query = urllib.parse.urlencode(
            {"ipAddress": ip, "maxAgeInDays": provider.max_age_days, "verbose": "true"}
        )
        status, payload = self.transport(
            f"https://api.abuseipdb.com/api/v2/check?{query}",
            {"Key": self.secrets.abuseipdb_api_key},
            self.config.lookup_timeout_seconds,
        )
        if status != 200:
            raise RuntimeError(f"AbuseIPDB returned HTTP {status}: {_api_error(payload)}")
        data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
        risk = max(0, min(100, int(data.get("abuseConfidenceScore") or 0)))
        reports = int(data.get("totalReports") or 0)
        reporters = int(data.get("numDistinctUsers") or 0)
        usage = str(data.get("usageType") or "")
        hosting = any(term in usage.lower() for term in ("hosting", "data center", "transit"))
        verdict = "malicious" if risk >= 80 else "suspicious" if risk >= 40 else "informational" if risk > 0 else "clean"
        summary = f"Abuse confidence {risk}/100 from {reports} report(s)"
        details = {
            "abuse_confidence_score": risk,
            "total_reports": reports,
            "distinct_reporters": reporters,
            "last_reported_at": str(data.get("lastReportedAt") or ""),
            "usage_type": usage,
            "isp": str(data.get("isp") or ""),
            "domain": str(data.get("domain") or ""),
        }
        return ProviderResult(
            ip, "abuseipdb", now, now + self.config.cache_seconds, "ok", verdict, risk,
            summary, details, confidence=risk,
            malicious_signal=verdict == "malicious",
            suspicious_signal=verdict == "suspicious",
            informational_signal=verdict == "informational",
            report_count=reports,
            distinct_reporter_count=reporters,
            classification=usage,
            is_tor=bool(data.get("isTor")),
            is_hosting=hosting,
            country_code=str(data.get("countryCode") or "")[:2].upper(),
        )

    def _query_greynoise(self, ip: str, now: int) -> ProviderResult:
        headers = {"key": self.secrets.greynoise_api_key} if self.secrets.greynoise_api_key else {}
        status, payload = self.transport(
            f"https://api.greynoise.io/v3/community/{urllib.parse.quote(ip, safe='')}",
            headers,
            self.config.lookup_timeout_seconds,
        )
        if status == 404:
            return ProviderResult(
                ip, "greynoise", now, now + self.config.cache_seconds,
                "not_found", "unknown", None, "No GreyNoise Community record", {},
            )
        if status != 200:
            raise RuntimeError(f"GreyNoise returned HTTP {status}: {_api_error(payload)}")
        classification = str(payload.get("classification") or "unknown").lower()
        noise = bool(payload.get("noise"))
        riot = bool(payload.get("riot"))
        name = str(payload.get("name") or "")
        if classification == "malicious":
            risk, verdict = 95, "malicious"
        elif classification in {"suspicious", "unknown"} and noise:
            risk, verdict = 55, "suspicious"
        elif classification == "benign" or riot:
            risk, verdict = 0, "informational"
        else:
            risk, verdict = None, "informational"
        summary = f"GreyNoise classification: {classification}" + (f" ({name})" if name else "")
        details = {
            "classification": classification,
            "noise": noise,
            "riot": riot,
            "name": name,
            "last_seen": str(payload.get("last_seen") or ""),
            "message": str(payload.get("message") or ""),
            "link": str(payload.get("link") or ""),
        }
        return ProviderResult(
            ip, "greynoise", now, now + self.config.cache_seconds, "ok", verdict, risk,
            summary, details,
            confidence=90 if classification == "malicious" else 60 if noise else 30,
            malicious_signal=classification == "malicious",
            suspicious_signal=verdict == "suspicious",
            informational_signal=verdict == "informational",
            classification=classification,
            is_known_service=riot,
        )

    def _query_spamhaus(self, ip: str, now: int) -> ProviderResult:
        dataset = self.config.spamhaus.dataset.upper()
        status, payload = self.transport(
            f"https://apibl.spamhaus.net/lookup/v1/{dataset}/{urllib.parse.quote(ip, safe=':')}",
            {"Authorization": f"Bearer {self.secrets.spamhaus_dqs_key}"},
            self.config.lookup_timeout_seconds,
        )
        if status == 404:
            return ProviderResult(
                ip, "spamhaus", now, now + self.config.cache_seconds,
                "not_listed", "clean", 0, f"Not listed in Spamhaus {dataset}",
                {"dataset": dataset, "return_codes": [], "listings": []}, confidence=80,
            )
        if status != 200:
            raise RuntimeError(f"Spamhaus returned HTTP {status}: {_api_error(payload)}")
        codes = [int(value) for value in payload.get("resp", []) if str(value).isdigit()]
        listings = []
        risk = 0
        for code in codes:
            name, code_risk, explanation = SPAMHAUS_CODES.get(
                code, (f"CODE-{code}", 60, "Unknown Spamhaus listing")
            )
            listings.append({"code": code, "dataset": name, "explanation": explanation, "risk_score": code_risk})
            risk = max(risk, code_risk)
        serious = any(item["dataset"] != "PBL" for item in listings)
        verdict = "malicious" if risk >= 85 else "suspicious" if serious else "informational"
        names = ", ".join(item["dataset"] for item in listings) or dataset
        return ProviderResult(
            ip, "spamhaus", now, now + self.config.cache_seconds, "listed", verdict, risk,
            f"Listed in Spamhaus: {names}",
            {"dataset": dataset, "return_codes": codes, "listings": listings},
            confidence=95 if serious else 70,
            malicious_signal=verdict == "malicious",
            suspicious_signal=verdict == "suspicious",
            informational_signal=verdict == "informational",
            report_count=len(listings),
            classification=names,
        )

    def _query_virustotal(self, ip: str, now: int) -> ProviderResult:
        status, payload = self.transport(
            f"https://www.virustotal.com/api/v3/ip_addresses/{urllib.parse.quote(ip, safe=':')}",
            {"x-apikey": self.secrets.virustotal_api_key},
            self.config.lookup_timeout_seconds,
        )
        if status != 200:
            raise RuntimeError(f"VirusTotal returned HTTP {status}: {_api_error(payload)}")
        data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
        attributes = data.get("attributes") if isinstance(data.get("attributes"), dict) else {}
        stats = attributes.get("last_analysis_stats") if isinstance(attributes.get("last_analysis_stats"), dict) else {}
        malicious = int(stats.get("malicious") or 0)
        suspicious = int(stats.get("suspicious") or 0)
        harmless = int(stats.get("harmless") or 0)
        undetected = int(stats.get("undetected") or 0)
        risk = min(100, malicious * 15 + suspicious * 5)
        verdict = "malicious" if malicious >= 5 else "suspicious" if malicious or suspicious else "clean"
        tags = [str(item) for item in attributes.get("tags", []) if isinstance(item, str)][:50]
        lower_tags = {item.lower() for item in tags}
        details = {
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "reputation": int(attributes.get("reputation") or 0),
            "country": str(attributes.get("country") or ""),
            "as_owner": str(attributes.get("as_owner") or ""),
            "asn": int(attributes.get("asn") or 0),
            "tags": tags,
            "last_modification_date": int(attributes.get("last_modification_date") or 0),
        }
        total = malicious + suspicious + harmless + undetected
        return ProviderResult(
            ip, "virustotal", now, now + self.config.cache_seconds, "ok", verdict, risk,
            f"{malicious} malicious and {suspicious} suspicious engine verdict(s)", details,
            confidence=min(100, max(20, total)),
            malicious_signal=verdict == "malicious",
            suspicious_signal=verdict == "suspicious",
            report_count=malicious + suspicious,
            distinct_reporter_count=total,
            classification="engine_consensus",
            is_tor="tor" in lower_tags,
            is_vpn="vpn" in lower_tags,
            is_cdn="cdn" in lower_tags,
            is_hosting="hosting" in lower_tags or "cloud" in lower_tags,
            country_code=str(attributes.get("country") or "")[:2].upper(),
        )

    def _aggregate(self, ip: str, results: dict[str, ProviderResult]) -> dict[str, Any]:
        unusable = {"disabled", "not_configured", "unconfigured", "rate_limited", "error", "not_applicable", "not_found"}
        usable = [item for item in results.values() if item.risk_score is not None and item.status not in unusable]
        weights = {"abuseipdb": 0.80, "greynoise": 0.90, "spamhaus": 1.00, "virustotal": 0.75}
        weighted = sorted(
            (max(0.0, min(100.0, float(item.risk_score))) * weights[item.provider] for item in usable),
            reverse=True,
        )
        combined_risk = 0.0
        if weighted:
            combined_risk = weighted[0]
            if len(weighted) > 1:
                combined_risk += weighted[1] * 0.25
            if len(weighted) > 2:
                combined_risk += sum(weighted[2:]) * 0.10
        combined_risk = min(100.0, combined_risk)
        score = None if not usable else max(0, 100 - round(combined_risk))
        risk = None if score is None else 100 - score
        malicious = [item for item in usable if item.malicious_signal or item.verdict == "malicious"]
        suspicious = [item for item in usable if item.suspicious_signal or item.verdict in {"suspicious", "high_risk"}]
        material = [item for item in usable if (item.risk_score or 0) >= 40]
        errors = [item for item in results.values() if item.status in {"error", "rate_limited"}]
        local = self.storage.local_evidence(ip)
        strong_local = bool(local["protection_event_present"])
        strong_corroboration = (
            len(malicious) >= 2
            or (len(malicious) >= 1 and len(suspicious) >= 1 and combined_risk >= 70)
            or (len(malicious) >= 1 and strong_local)
        )
        if not usable:
            verdict = "unrated"
            summary = "No enabled provider returned usable reputation evidence."
            evidence_level = "no_usable_evidence"
        elif strong_corroboration:
            verdict = "malicious"
            summary = "Strong corroborated reputation evidence indicates malicious activity."
            evidence_level = "strong_corroboration"
        elif len(malicious) == 1:
            verdict = "high_risk"
            summary = "One provider reported high-risk or malicious reputation. Independent malicious corroboration was not available."
            evidence_level = "single_provider_high_risk"
        elif len(material) >= 2:
            verdict = "suspicious"
            summary = "Multiple providers reported material reputation concern."
            evidence_level = "material_multi_provider_concern"
        elif material or suspicious or (risk is not None and risk >= 20):
            verdict = "low_concern"
            summary = "Limited reputation concern was reported without malicious confirmation."
            evidence_level = "low_concern"
        else:
            verdict = "good"
            summary = "No strong malicious reputation signal was reported."
            evidence_level = "clean_or_no_material_concern"
        return {
            "ip": ip,
            "score": score,
            "reputation_score": score,
            "reputation_risk": risk,
            "verdict": verdict,
            "summary": summary,
            "evidence_level": evidence_level,
            "provider_count": len(usable),
            "malicious_count": len(malicious),
            "suspicious_count": len(suspicious),
            "error_count": len(errors),
            "scoring_model": "edgewatch-reputation-v1",
            "score_direction": "100_is_best",
            "risk_direction": "100_is_worst",
            "observe_only": True,
            "enforcement_enabled": False,
            "local_evidence": local,
            "providers": [results[name].to_dict() for name in sorted(results)],
        }


class ReputationProbe:
    """Nonblocking passive enrichment worker for public IPs observed by EdgeWatch."""

    def __init__(self, engine: ReputationEngine):
        self.engine = engine
        self._queue: queue.Queue[str | None] = queue.Queue(maxsize=engine.config.queue_limit)
        self._queued: set[str] = set()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stopped = threading.Event()
        self._last_cleanup = 0
        if engine.config.enabled:
            self._thread = threading.Thread(target=self._run, name="edgewatch-reputation-probe", daemon=True)
            self._thread.start()

    def observe_snapshot(self, snapshot: dict[str, Any], now: int | None = None) -> int:
        observations = observations_from_snapshot(snapshot, now=now)
        ips: set[str] = set()
        for observation in observations:
            try:
                self.engine.storage.record_observation(observation)
                ips.add(observation.ip)
            except (ValueError, sqlite3.Error):
                LOGGER.exception("unable to persist reputation observation")
        if not self.engine.config.enabled:
            return len(ips)
        for ip in sorted(ips):
            if not self.engine.needs_enrichment(ip, now=now):
                continue
            with self._lock:
                if ip in self._queued:
                    continue
                self._queued.add(ip)
            try:
                self._queue.put_nowait(ip)
            except queue.Full:
                with self._lock:
                    self._queued.discard(ip)
                LOGGER.warning("reputation queue is full; deferred enrichment for %s", ip)
                break
        return len(ips)

    def _maybe_cleanup(self) -> None:
        now = int(time.time())
        if now - self._last_cleanup < self.engine.config.cleanup_interval_seconds:
            return
        self._last_cleanup = now
        try:
            self.engine.storage.cleanup(
                observation_retention_days=self.engine.config.observation_retention_days,
                provider_query_retention_days=self.engine.config.provider_query_retention_days,
                batch_size=self.engine.config.cleanup_batch_size,
                now=now,
            )
        except Exception:
            LOGGER.exception("reputation retention cleanup failed")

    def _run(self) -> None:
        while not self._stopped.is_set():
            self._maybe_cleanup()
            try:
                ip = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue
            if ip is None:
                self._queue.task_done()
                break
            try:
                self.engine.query_ip(ip, record_manual=False)
            except Exception:
                LOGGER.exception("reputation lookup failed for %s", ip)
            finally:
                with self._lock:
                    self._queued.discard(ip)
                self._queue.task_done()
            if self.engine.config.worker_interval_seconds > 0:
                self._stopped.wait(self.engine.config.worker_interval_seconds)

    def close(self, timeout: float = 2.0) -> None:
        self._stopped.set()
        if self._thread is None:
            return
        with suppress(queue.Full):
            self._queue.put_nowait(None)
        self._thread.join(timeout=timeout)


def _provider_result_from_row(row: sqlite3.Row) -> ProviderResult:
    keys = set(row.keys())
    def value(name: str, default: Any = None) -> Any:
        return row[name] if name in keys else default
    return ProviderResult(
        ip=str(row["ip"]),
        provider=str(row["provider"]),
        checked_at=int(row["checked_at"]),
        expires_at=int(row["expires_at"]),
        status=str(row["status"]),
        verdict=str(row["verdict"]),
        risk_score=None if row["risk_score"] is None else int(row["risk_score"]),
        summary=str(row["summary"]),
        details=_json_object(row["details_json"]),
        error=str(row["error"]),
        cached=True,
        confidence=None if value("confidence") is None else int(value("confidence")),
        malicious_signal=bool(value("malicious_signal", 0)),
        suspicious_signal=bool(value("suspicious_signal", 0)),
        informational_signal=bool(value("informational_signal", 0)),
        report_count=None if value("report_count") is None else int(value("report_count")),
        distinct_reporter_count=None if value("distinct_reporter_count") is None else int(value("distinct_reporter_count")),
        classification=str(value("classification", "")),
        is_tor=bool(value("is_tor", 0)),
        is_vpn=bool(value("is_vpn", 0)),
        is_hosting=bool(value("is_hosting", 0)),
        is_cdn=bool(value("is_cdn", 0)),
        is_known_service=bool(value("is_known_service", 0)),
        country_code=str(value("country_code", "")),
    )


def _observation_row(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "ip": str(row["ip"]),
        "observed_at": int(row["observed_at"]),
        "observation_source": str(row["observation_source"]),
        "direction": str(row["direction"]),
        "local_address": str(row["local_address"] or ""),
        "local_port": None if row["local_port"] is None else int(row["local_port"]),
        "remote_port": None if row["remote_port"] is None else int(row["remote_port"]),
        "protocol": str(row["protocol"] or ""),
        "service_id": str(row["service_id"] or ""),
        "service_name": str(row["service_name"] or ""),
        "process_name": str(row["process_name"] or ""),
        "hostname": str(row["hostname"] or ""),
        "request_method": str(row["request_method"] or ""),
        "request_path_class": str(row["request_path_class"] or ""),
        "request_category": str(row["request_category"] or ""),
        "request_status": None if row["request_status"] is None else int(row["request_status"]),
        "protection_event_present": bool(row["protection_event_present"]),
        "snapshot_reference": str(row["snapshot_reference"] or ""),
        "details": _json_object(row["details_json"]),
    }


def _api_error(payload: dict[str, Any]) -> str:
    errors = payload.get("errors")
    if isinstance(errors, list):
        details = [str(item.get("detail") or item.get("message") or "") for item in errors if isinstance(item, dict)]
        if any(details):
            return "; ".join(item for item in details if item)[:240]
    for key in ("message", "detail", "error"):
        value = payload.get(key)
        if value:
            return str(value)[:240]
    return "provider request failed"

# R14 additive compatibility layer; keep R13 above for regression comparison.
_R13_OBSERVATIONS_FROM_SNAPSHOT = observations_from_snapshot
from .reputation_r14 import (  # noqa: E402
    REPUTATION_POLICY as REPUTATION_POLICY,
)
from .reputation_r14 import (  # noqa: E402
    REPUTATION_SCHEMA_VERSION as REPUTATION_SCHEMA_VERSION,
)
from .reputation_r14 import (  # noqa: E402
    ProviderResult as ProviderResult,  # noqa: F811
)
from .reputation_r14 import (  # noqa: E402
    ReputationEngine as ReputationEngine,  # noqa: F811
)
from .reputation_r14 import (  # noqa: E402
    ReputationProbe as ReputationProbe,  # noqa: F811
)
from .reputation_r14 import (  # noqa: E402
    ReputationStorage as ReputationStorage,  # noqa: F811
)
from .reputation_r14 import (  # noqa: E402
    _provider_result_from_row as _provider_result_from_row,
)
from .reputation_r14 import (  # noqa: E402
    calculate_aggregate as calculate_aggregate,
)
from .reputation_r14 import (  # noqa: E402
    normalize_provider_result as normalize_provider_result,
)
from .reputation_r14 import (  # noqa: E402
    observations_from_snapshot as observations_from_snapshot,
)

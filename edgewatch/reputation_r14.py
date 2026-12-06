from __future__ import annotations

import contextlib
import json
import logging
import queue
import sqlite3
import threading
import time
import urllib.parse
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import reputation as legacy

LOGGER = logging.getLogger("edgewatch.reputation")
REPUTATION_SCHEMA_VERSION = 14
ACTIVITY_GROUP_WINDOW_SECONDS = 60
PROCESSING_EVENT_RETENTION_DAYS_MINIMUM = 30

# Central provider policy. These constants are intentionally defined in one
# place so provider parsing, migration, API output, and documentation cannot
# silently drift apart.
REPUTATION_POLICY: dict[str, dict[str, Any]] = {
    "abuseipdb": {
        "malicious_score_min": 80,
        "malicious_report_min": 1,
        "suspicious_score_min": 40,
        "informational_score_min": 1,
        "hosting_terms": (
            "hosting",
            "data center",
            "datacenter",
            "transit",
            "cloud provider",
            "content delivery",
        ),
    },
    "greynoise": {
        "malicious_risk": 95,
        "unknown_noise_risk": 55,
        "unknown_noise_policy": "suspicious",
        "supported_address_families": ("ipv4",),
    },
}

PROVIDER_USABLE_STATUSES = {"ok", "listed", "not_listed"}
PROVIDER_NON_EVIDENCE_STATUSES = {
    "disabled",
    "not_configured",
    "unconfigured",
    "rate_limited",
    "error",
    "not_applicable",
    "not_found",
}

ACTIVITY_FILTERS = {
    "direction": legacy.OBSERVATION_DIRECTIONS,
    "address_family": {"ipv4", "ipv6"},
    "observation_source": legacy.OBSERVATION_SOURCES,
    "verdict": {"good", "unrated", "unknown", "informational", "low_concern", "suspicious", "high_risk", "malicious"},
    "provider_state": {"pending", "fresh", "cached", "provider_error", "not_applicable", "disabled"},
    "enforcement_eligible": {"true", "false"},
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
    malicious_signal: bool | None = None
    suspicious_signal: bool | None = None
    informational_signal: bool | None = None
    report_count: int | None = None
    distinct_reporter_count: int | None = None
    classification: str | None = None
    is_tor: bool | None = None
    is_vpn: bool | None = None
    is_hosting: bool | None = None
    is_cdn: bool | None = None
    is_known_service: bool | None = None
    country_code: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "provider": self.provider,
            "address_family": legacy._address_family(self.ip),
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
            "details": _public_provider_details(self.provider, self.details),
        }


def _optional_bool(value: Any) -> bool | None:
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in {"1", "true", "yes", "on"}:
        return True
    if text in {"0", "false", "no", "off"}:
        return False
    return None


def _optional_int(value: Any, *, minimum: int | None = None, maximum: int | None = None) -> int | None:
    if value is None or value == "":
        return None
    try:
        result = int(value)
    except (TypeError, ValueError):
        return None
    if minimum is not None:
        result = max(minimum, result)
    if maximum is not None:
        result = min(maximum, result)
    return result


def _optional_text(value: Any, limit: int = 240) -> str | None:
    text = str(value or "").replace("\x00", "").strip()
    return text[:limit] if text else None


def _first_value(payload: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in payload and payload[key] not in (None, ""):
            return payload[key]
    return None


def _raw_provider_payload(details: dict[str, Any]) -> dict[str, Any]:
    for key in ("data", "result", "response"):
        candidate = details.get(key)
        if isinstance(candidate, dict):
            merged = dict(details)
            merged.update(candidate)
            return merged
    return details


def _normalize_abuseipdb(
    ip: str,
    checked_at: int,
    expires_at: int,
    status: str,
    details: dict[str, Any],
    *,
    existing: dict[str, Any] | None = None,
    cached: bool = False,
    error: str = "",
) -> ProviderResult:
    raw = _raw_provider_payload(details)
    old = existing or {}
    risk = _optional_int(
        _first_value(raw, "abuseConfidenceScore", "abuse_confidence_score")
        if _first_value(raw, "abuseConfidenceScore", "abuse_confidence_score") is not None
        else old.get("risk_score"),
        minimum=0,
        maximum=100,
    )
    reports = _optional_int(_first_value(raw, "totalReports", "total_reports", "report_count"))
    if reports is None:
        reports = _optional_int(old.get("report_count"))
    reporters = _optional_int(
        _first_value(raw, "numDistinctUsers", "num_distinct_users", "distinct_reporters", "distinct_reporter_count")
    )
    if reporters is None:
        reporters = _optional_int(old.get("distinct_reporter_count"))
    usage = _optional_text(_first_value(raw, "usageType", "usage_type"), 160)
    if usage is None:
        usage = _optional_text(old.get("classification"), 160)
    country = _optional_text(_first_value(raw, "countryCode", "country_code"), 2)
    if country is None:
        country = _optional_text(old.get("country_code"), 2)
    country = country.upper() if country else None
    is_tor = _optional_bool(_first_value(raw, "isTor", "is_tor"))
    if is_tor is None:
        is_tor = _optional_bool(old.get("is_tor"))
    whitelisted = _optional_bool(_first_value(raw, "isWhitelisted", "is_whitelisted"))
    hosting: bool | None = None
    if usage:
        hosting = any(term in usage.lower() for term in REPUTATION_POLICY["abuseipdb"]["hosting_terms"])
    elif old.get("is_hosting") is not None:
        hosting = _optional_bool(old.get("is_hosting"))

    normalized_status = status or str(old.get("status") or "unknown")
    if normalized_status in PROVIDER_NON_EVIDENCE_STATUSES:
        verdict = "unknown"
        malicious_signal = False if normalized_status in {"not_found", "not_applicable"} else None
        suspicious_signal = False if normalized_status in {"not_found", "not_applicable"} else None
        informational_signal = False if normalized_status in {"not_found", "not_applicable"} else None
    elif risk is None:
        verdict = str(old.get("verdict") or "unknown")
        malicious_signal = _optional_bool(old.get("malicious_signal"))
        suspicious_signal = _optional_bool(old.get("suspicious_signal"))
        informational_signal = _optional_bool(old.get("informational_signal"))
    else:
        policy = REPUTATION_POLICY["abuseipdb"]
        qualifying_reports = max(reports or 0, reporters or 0)
        if risk >= policy["malicious_score_min"] and qualifying_reports >= policy["malicious_report_min"]:
            verdict = "malicious"
        elif risk >= policy["suspicious_score_min"]:
            verdict = "suspicious"
        elif risk >= policy["informational_score_min"]:
            verdict = "informational"
        else:
            verdict = "clean"
        malicious_signal = verdict == "malicious"
        suspicious_signal = verdict == "suspicious"
        informational_signal = verdict == "informational"

    if normalized_status == "ok" and risk is not None:
        if risk == 0:
            summary = "No material AbuseIPDB abuse evidence was reported"
        elif reports is not None:
            summary = f"{risk}% abuse confidence across {reports} recent report{'s' if reports != 1 else ''}"
        else:
            summary = f"AbuseIPDB reported {risk}% abuse confidence"
    else:
        summary = _optional_text(old.get("summary"), 500) or (
            "No AbuseIPDB result" if normalized_status == "not_found" else "AbuseIPDB result is unavailable"
        )

    normalized_details = {
        "abuse_confidence_score": risk,
        "total_reports": reports,
        "distinct_reporters": reporters,
        "country_code": country,
        "usage_type": usage,
        "isp": _optional_text(_first_value(raw, "isp"), 240),
        "domain": _optional_text(_first_value(raw, "domain"), 240),
        "is_tor": is_tor,
        "is_whitelisted": whitelisted,
        "last_reported_at": _optional_text(_first_value(raw, "lastReportedAt", "last_reported_at"), 80),
    }
    return ProviderResult(
        ip=ip,
        provider="abuseipdb",
        checked_at=checked_at,
        expires_at=expires_at,
        status=normalized_status,
        verdict=verdict,
        risk_score=risk,
        summary=summary,
        details={key: value for key, value in normalized_details.items() if value is not None},
        error=error[:240],
        cached=cached,
        confidence=None,
        malicious_signal=malicious_signal,
        suspicious_signal=suspicious_signal,
        informational_signal=informational_signal,
        report_count=reports,
        distinct_reporter_count=reporters,
        classification=usage,
        is_tor=is_tor,
        is_vpn=None,
        is_hosting=hosting,
        is_cdn=None,
        is_known_service=None,
        country_code=country,
    )


def _normalize_greynoise(
    ip: str,
    checked_at: int,
    expires_at: int,
    status: str,
    details: dict[str, Any],
    *,
    existing: dict[str, Any] | None = None,
    cached: bool = False,
    error: str = "",
) -> ProviderResult:
    raw = _raw_provider_payload(details)
    old = existing or {}
    normalized_status = status or str(old.get("status") or "unknown")
    classification = _optional_text(_first_value(raw, "classification"), 80)
    if classification is None:
        classification = _optional_text(old.get("classification"), 80)
    classification = classification.lower() if classification else None
    noise = _optional_bool(_first_value(raw, "noise"))
    riot = _optional_bool(_first_value(raw, "riot"))
    name = _optional_text(_first_value(raw, "name"), 240)

    if normalized_status == "not_applicable":
        verdict = "unknown"
        risk = None
        malicious_signal = False
        suspicious_signal = False
        informational_signal = False
        summary = "Provider does not support IPv6 lookups"
    elif normalized_status == "not_found":
        verdict = "unknown"
        risk = None
        malicious_signal = False
        suspicious_signal = False
        informational_signal = False
        summary = "GreyNoise Community had no record for this address"
    elif normalized_status in {"error", "rate_limited", "disabled", "not_configured", "unconfigured"}:
        verdict = "unknown"
        risk = None
        malicious_signal = None
        suspicious_signal = None
        informational_signal = None
        summary = _optional_text(old.get("summary"), 500) or "GreyNoise result is unavailable"
    elif classification == "malicious":
        verdict = "malicious"
        risk = int(REPUTATION_POLICY["greynoise"]["malicious_risk"])
        malicious_signal, suspicious_signal, informational_signal = True, False, False
        summary = "GreyNoise classification: malicious" + (f" ({name})" if name else "")
    elif classification == "benign" or riot is True:
        verdict = "informational"
        risk = 0
        malicious_signal, suspicious_signal, informational_signal = False, False, True
        summary = "GreyNoise identified informational or trusted service activity" + (f" ({name})" if name else "")
    elif noise is True:
        verdict = str(REPUTATION_POLICY["greynoise"]["unknown_noise_policy"])
        risk = int(REPUTATION_POLICY["greynoise"]["unknown_noise_risk"])
        malicious_signal, suspicious_signal, informational_signal = False, True, False
        summary = "GreyNoise observed internet scanning activity without a malicious classification"
    else:
        verdict = "informational"
        risk = None
        malicious_signal, suspicious_signal, informational_signal = False, False, True
        summary = "GreyNoise returned informational evidence without a material malicious signal"

    normalized_details = {
        "classification": classification,
        "noise": noise,
        "riot": riot,
        "name": name,
        "last_seen": _optional_text(_first_value(raw, "last_seen"), 80),
        "message": _optional_text(_first_value(raw, "message"), 500),
        "link": _optional_text(_first_value(raw, "link"), 500),
    }
    return ProviderResult(
        ip=ip,
        provider="greynoise",
        checked_at=checked_at,
        expires_at=expires_at,
        status=normalized_status,
        verdict=verdict,
        risk_score=risk,
        summary=summary,
        details={key: value for key, value in normalized_details.items() if value is not None},
        error=error[:240],
        cached=cached,
        confidence=None,
        malicious_signal=malicious_signal,
        suspicious_signal=suspicious_signal,
        informational_signal=informational_signal,
        classification=classification,
        is_tor=None,
        is_vpn=None,
        is_hosting=None,
        is_cdn=None,
        is_known_service=True if riot is True else False if riot is False else None,
        country_code=None,
    )


def _normalize_generic(
    ip: str,
    provider: str,
    checked_at: int,
    expires_at: int,
    status: str,
    details: dict[str, Any],
    *,
    existing: dict[str, Any] | None = None,
    cached: bool = False,
    error: str = "",
) -> ProviderResult:
    old = existing or {}
    verdict = str(old.get("verdict") or "unknown")
    risk = _optional_int(old.get("risk_score"), minimum=0, maximum=100)
    return ProviderResult(
        ip=ip,
        provider=provider,
        checked_at=checked_at,
        expires_at=expires_at,
        status=status or str(old.get("status") or "unknown"),
        verdict=verdict,
        risk_score=risk,
        summary=_optional_text(old.get("summary"), 500) or f"{provider} result",
        details=legacy.sanitize_details(details),
        error=error[:240],
        cached=cached,
        confidence=_optional_int(old.get("confidence"), minimum=0, maximum=100),
        malicious_signal=_optional_bool(old.get("malicious_signal")),
        suspicious_signal=_optional_bool(old.get("suspicious_signal")),
        informational_signal=_optional_bool(old.get("informational_signal")),
        report_count=_optional_int(old.get("report_count")),
        distinct_reporter_count=_optional_int(old.get("distinct_reporter_count")),
        classification=_optional_text(old.get("classification"), 160),
        is_tor=_optional_bool(old.get("is_tor")),
        is_vpn=_optional_bool(old.get("is_vpn")),
        is_hosting=_optional_bool(old.get("is_hosting")),
        is_cdn=_optional_bool(old.get("is_cdn")),
        is_known_service=_optional_bool(old.get("is_known_service")),
        country_code=(_optional_text(old.get("country_code"), 2) or None),
    )


def normalize_provider_result(
    *,
    ip: str,
    provider: str,
    checked_at: int,
    expires_at: int,
    status: str,
    details: dict[str, Any],
    existing: dict[str, Any] | None = None,
    cached: bool = False,
    error: str = "",
) -> ProviderResult:
    if provider == "abuseipdb":
        return _normalize_abuseipdb(
            ip, checked_at, expires_at, status, details,
            existing=existing, cached=cached, error=error,
        )
    if provider == "greynoise":
        return _normalize_greynoise(
            ip, checked_at, expires_at, status, details,
            existing=existing, cached=cached, error=error,
        )
    return _normalize_generic(
        ip, provider, checked_at, expires_at, status, details,
        existing=existing, cached=cached, error=error,
    )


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
        summary=str(row["summary"] or ""),
        details=legacy._json_object(row["details_json"]),
        error=str(row["error"] or ""),
        cached=True,
        confidence=None if value("confidence") is None else int(value("confidence")),
        malicious_signal=_optional_bool(value("malicious_signal")),
        suspicious_signal=_optional_bool(value("suspicious_signal")),
        informational_signal=_optional_bool(value("informational_signal")),
        report_count=None if value("report_count") is None else int(value("report_count")),
        distinct_reporter_count=None if value("distinct_reporter_count") is None else int(value("distinct_reporter_count")),
        classification=_optional_text(value("classification"), 160),
        is_tor=_optional_bool(value("is_tor")),
        is_vpn=_optional_bool(value("is_vpn")),
        is_hosting=_optional_bool(value("is_hosting")),
        is_cdn=_optional_bool(value("is_cdn")),
        is_known_service=_optional_bool(value("is_known_service")),
        country_code=_optional_text(value("country_code"), 2),
    )


def _public_provider_details(provider: str, details: dict[str, Any]) -> dict[str, Any]:
    allowlists = {
        "abuseipdb": {
            "abuse_confidence_score", "total_reports", "distinct_reporters", "country_code",
            "usage_type", "isp", "domain", "is_tor", "is_whitelisted", "last_reported_at",
        },
        "greynoise": {"classification", "noise", "riot", "name", "last_seen", "message", "link"},
        "spamhaus": {"dataset", "return_codes", "listings"},
        "virustotal": {
            "malicious", "suspicious", "harmless", "undetected", "reputation", "country",
            "as_owner", "asn", "tags", "last_modification_date",
        },
    }
    clean = legacy.sanitize_details(details)
    allowed = allowlists.get(provider, set())
    return {key: clean[key] for key in sorted(allowed) if key in clean}


def _provider_disagreements(results: dict[str, ProviderResult]) -> list[str]:
    material = {
        name: result.verdict
        for name, result in results.items()
        if result.status not in PROVIDER_NON_EVIDENCE_STATUSES
    }
    if len(set(material.values())) <= 1:
        return []
    harmful = sorted(name for name, verdict in material.items() if verdict in {"malicious", "suspicious", "high_risk"})
    non_harmful = sorted(name for name, verdict in material.items() if verdict in {"clean", "good", "informational", "unknown"})
    disagreements: list[str] = []
    if harmful and non_harmful:
        disagreements.append(
            f"Provider disagreement: {', '.join(harmful)} reported concern while {', '.join(non_harmful)} did not report material malicious evidence."
        )
    else:
        rendered = ", ".join(f"{name}={verdict}" for name, verdict in sorted(material.items()))
        disagreements.append(f"Provider verdicts differ: {rendered}.")
    return disagreements


def calculate_aggregate(
    ip: str,
    results: dict[str, ProviderResult],
    local: dict[str, Any] | None = None,
) -> dict[str, Any]:
    usable = [
        item for item in results.values()
        if item.risk_score is not None and item.status not in PROVIDER_NON_EVIDENCE_STATUSES
    ]
    weights = {"abuseipdb": 0.80, "greynoise": 0.90, "spamhaus": 1.00, "virustotal": 0.75}
    weighted = sorted(
        (max(0.0, min(100.0, float(item.risk_score))) * weights.get(item.provider, 0.75) for item in usable),
        reverse=True,
    )
    combined_risk = 0.0
    if weighted:
        combined_risk = weighted[0]
        if len(weighted) > 1:
            combined_risk += weighted[1] * 0.25
        if len(weighted) > 2:
            combined_risk += sum(weighted[2:]) * 0.10
    risk = None if not weighted else max(0, min(100, round(combined_risk)))
    score = None if risk is None else max(0, min(100, 100 - risk))

    malicious = [item for item in usable if item.malicious_signal is True or item.verdict == "malicious"]
    suspicious = [item for item in usable if item.suspicious_signal is True or item.verdict in {"suspicious", "high_risk"}]
    material = [item for item in usable if (item.risk_score or 0) >= 40]
    errors = [item for item in results.values() if item.status in {"error", "rate_limited"}]
    local_evidence = local or {
        "protection_event_present": False,
        "security_relevance": "unknown_context",
        "enforcement_eligible": False,
        "eligibility_reason": "Insufficient observation context",
    }
    strong_local = bool(local_evidence.get("protection_event_present"))
    strong_corroboration = (
        len(malicious) >= 2
        or (len(malicious) >= 1 and len(suspicious) >= 1 and (risk or 0) >= 70)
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
        summary = "One provider reported malicious reputation without independent malicious corroboration."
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
        summary = "No material malicious reputation evidence was reported. This does not prove the address is safe."
        evidence_level = "no_material_malicious_evidence"
    disagreements = _provider_disagreements(results)
    if disagreements:
        summary = f"{summary} {disagreements[0]}"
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
        "provider_disagreements": disagreements,
        "scoring_model": "edgewatch-reputation-v2",
        "score_direction": "100_is_best",
        "risk_direction": "100_is_worst",
        "observe_only": True,
        "enforcement_enabled": False,
        "local_evidence": local_evidence,
        "providers": [results[name].to_dict() for name in sorted(results)],
    }


class ReputationStorage(legacy.ReputationStorage):
    def initialize(self) -> None:
        # Preserve every R13 table and migration first, then apply the additive
        # R14 schema and local-only backfill. The normalization marker prevents
        # routine API construction and five-second polling from re-reading the
        # full provider and aggregate history after migration has completed.
        super().initialize()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            self._create_r14_tables(connection)
            previous_version_row = connection.execute(
                "SELECT value FROM reputation_metadata WHERE key = 'schema_version'"
            ).fetchone()
            normalization_row = connection.execute(
                "SELECT value FROM reputation_metadata WHERE key = 'normalization_version'"
            ).fetchone()
            try:
                previous_version = int(previous_version_row["value"]) if previous_version_row else 0
            except (TypeError, ValueError):
                previous_version = 0
            table_rebuilt = self._migrate_provider_results(connection)
            self._create_r14_indexes(connection)
            needs_backfill = (
                table_rebuilt
                or previous_version < REPUTATION_SCHEMA_VERSION
                or normalization_row is None
                or str(normalization_row["value"]) != "provider-normalization-r14-v1"
            )
            if needs_backfill:
                self._backfill_provider_results(connection)
                self._backfill_aggregates(connection)
                connection.execute(
                    "INSERT INTO reputation_metadata(key, value, updated_at) "
                    "VALUES ('normalization_version', 'provider-normalization-r14-v1', ?) "
                    "ON CONFLICT(key) DO UPDATE SET "
                    "value = excluded.value, updated_at = excluded.updated_at",
                    (int(time.time()),),
                )
            connection.execute(
                "INSERT INTO reputation_metadata(key, value, updated_at) VALUES ('schema_version', ?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                (str(REPUTATION_SCHEMA_VERSION), int(time.time())),
            )
            connection.execute(
                "INSERT INTO reputation_metadata(key, value, updated_at) VALUES ('observe_only', 'true', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = 'true', updated_at = excluded.updated_at",
                (int(time.time()),),
            )
            connection.execute(
                "INSERT INTO reputation_metadata(key, value, updated_at) VALUES ('enforcement_enabled', 'false', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = 'false', updated_at = excluded.updated_at",
                (int(time.time()),),
            )

    @staticmethod
    def _create_r14_tables(connection: sqlite3.Connection) -> None:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS reputation_metadata (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS reputation_processing_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                provider TEXT,
                event_at INTEGER NOT NULL,
                event_type TEXT NOT NULL,
                outcome TEXT NOT NULL,
                message TEXT NOT NULL,
                details_json TEXT NOT NULL DEFAULT '{}',
                FOREIGN KEY(ip) REFERENCES reputation_ips(ip) ON DELETE CASCADE
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS reputation_runtime_state (
                singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                queue_depth INTEGER NOT NULL DEFAULT 0,
                oldest_queued_at INTEGER NOT NULL DEFAULT 0,
                processed_total INTEGER NOT NULL DEFAULT 0,
                last_processed_at INTEGER NOT NULL DEFAULT 0,
                last_cleanup_at INTEGER NOT NULL DEFAULT 0,
                last_cleanup_json TEXT NOT NULL DEFAULT '{}'
            )
            """
        )
        connection.execute("INSERT OR IGNORE INTO reputation_runtime_state(singleton) VALUES (1)")

    @staticmethod
    def _provider_table_sql(name: str) -> str:
        return f"""
            CREATE TABLE {name} (
                ip TEXT NOT NULL,
                provider TEXT NOT NULL,
                checked_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                status TEXT NOT NULL,
                verdict TEXT NOT NULL,
                risk_score INTEGER,
                confidence INTEGER,
                malicious_signal INTEGER,
                suspicious_signal INTEGER,
                informational_signal INTEGER,
                report_count INTEGER,
                distinct_reporter_count INTEGER,
                classification TEXT,
                is_tor INTEGER,
                is_vpn INTEGER,
                is_hosting INTEGER,
                is_cdn INTEGER,
                is_known_service INTEGER,
                country_code TEXT,
                address_family TEXT NOT NULL DEFAULT '',
                summary TEXT NOT NULL,
                details_json TEXT NOT NULL,
                error TEXT NOT NULL DEFAULT '',
                PRIMARY KEY(ip, provider),
                FOREIGN KEY(ip) REFERENCES reputation_ips(ip) ON DELETE CASCADE
            )
        """

    def _migrate_provider_results(self, connection: sqlite3.Connection) -> bool:
        table_info = connection.execute("PRAGMA table_info(reputation_provider_results)").fetchall()
        if not table_info:
            connection.execute(self._provider_table_sql("reputation_provider_results"))
            return True
        nullable_columns = {
            "malicious_signal", "suspicious_signal", "informational_signal", "classification",
            "is_tor", "is_vpn", "is_hosting", "is_cdn", "is_known_service", "country_code",
        }
        needs_rebuild = any(
            str(row["name"]) in nullable_columns and int(row["notnull"]) == 1
            for row in table_info
        )
        if not needs_rebuild:
            return False
        rows = connection.execute("SELECT * FROM reputation_provider_results ORDER BY ip, provider").fetchall()
        connection.execute("DROP TABLE IF EXISTS reputation_provider_results_r14_new")
        connection.execute(self._provider_table_sql("reputation_provider_results_r14_new"))
        for row in rows:
            self._insert_provider_row(connection, _provider_result_from_row(row), table="reputation_provider_results_r14_new")
        connection.execute("DROP TABLE reputation_provider_results")
        connection.execute("ALTER TABLE reputation_provider_results_r14_new RENAME TO reputation_provider_results")
        return True

    @staticmethod
    def _create_r14_indexes(connection: sqlite3.Connection) -> None:
        statements = (
            "CREATE INDEX IF NOT EXISTS idx_reputation_ips_verdict ON reputation_ips(verdict, last_observed DESC)",
            "CREATE INDEX IF NOT EXISTS idx_reputation_ips_relevance ON reputation_ips(security_relevance, last_observed DESC)",
            "CREATE INDEX IF NOT EXISTS idx_reputation_ips_enforcement ON reputation_ips(enforcement_eligible, last_observed DESC)",
            "CREATE INDEX IF NOT EXISTS idx_reputation_provider_expiry ON reputation_provider_results(provider, expires_at)",
            "CREATE INDEX IF NOT EXISTS idx_reputation_provider_checked ON reputation_provider_results(provider, checked_at DESC)",
            "CREATE INDEX IF NOT EXISTS idx_reputation_provider_status_family ON reputation_provider_results(status, address_family, provider)",
            "CREATE INDEX IF NOT EXISTS idx_reputation_provider_verdict ON reputation_provider_results(verdict, checked_at DESC)",
            "CREATE INDEX IF NOT EXISTS idx_reputation_observations_cursor ON reputation_observations(id, observed_at)",
            "CREATE INDEX IF NOT EXISTS idx_reputation_observations_group ON reputation_observations(ip, observation_source, direction, service_id, hostname, request_path_class, observed_at DESC)",
            "CREATE INDEX IF NOT EXISTS idx_reputation_processing_cursor ON reputation_processing_events(id, event_at)",
            "CREATE INDEX IF NOT EXISTS idx_reputation_processing_ip ON reputation_processing_events(ip, event_at DESC, id DESC)",
            "CREATE INDEX IF NOT EXISTS idx_reputation_processing_provider ON reputation_processing_events(provider, event_at DESC, outcome)",
        )
        for statement in statements:
            connection.execute(statement)

    def _backfill_provider_results(self, connection: sqlite3.Connection) -> None:
        rows = connection.execute("SELECT * FROM reputation_provider_results ORDER BY ip, provider").fetchall()
        for row in rows:
            existing = {key: row[key] for key in row.keys()}  # noqa: SIM118 -- sqlite3.Row iteration yields values
            details = legacy._json_object(row["details_json"])
            normalized = normalize_provider_result(
                ip=str(row["ip"]),
                provider=str(row["provider"]),
                checked_at=int(row["checked_at"]),
                expires_at=int(row["expires_at"]),
                status=str(row["status"]),
                details=details,
                existing=existing,
                cached=True,
                error=str(row["error"] or ""),
            )
            self._insert_provider_row(connection, normalized)

    def _backfill_aggregates(self, connection: sqlite3.Connection) -> None:
        ip_rows = connection.execute("SELECT * FROM reputation_ips ORDER BY ip").fetchall()
        for ip_row in ip_rows:
            ip = str(ip_row["ip"])
            provider_rows = connection.execute(
                "SELECT * FROM reputation_provider_results WHERE ip = ? ORDER BY provider",
                (ip,),
            ).fetchall()
            results = {str(row["provider"]): _provider_result_from_row(row) for row in provider_rows}
            local = self._local_evidence_connection(connection, ip)
            aggregate = calculate_aggregate(ip, results, local)
            if aggregate["score"] is None and not provider_rows and ip_row["score"] is not None:
                preserved_score = max(0, min(100, int(ip_row["score"])))
                aggregate.update(
                    {
                        "score": preserved_score,
                        "reputation_score": preserved_score,
                        "reputation_risk": 100 - preserved_score,
                        "verdict": str(ip_row["verdict"] or "unrated"),
                        "summary": str(ip_row["summary"] or "Legacy aggregate score preserved without provider detail."),
                        "scoring_model": "edgewatch-reputation-legacy-preserved",
                    }
                )
            self._upsert_aggregate(connection, ip, aggregate, int(ip_row["last_checked"] or time.time()))

    @staticmethod
    def _local_evidence_connection(connection: sqlite3.Connection, ip: str) -> dict[str, Any]:
        row = connection.execute(
            "SELECT security_relevance, enforcement_eligible, eligibility_reason FROM reputation_ips WHERE ip = ?",
            (ip,),
        ).fetchone()
        protection = connection.execute(
            "SELECT MAX(protection_event_present) AS present FROM reputation_observations WHERE ip = ?",
            (ip,),
        ).fetchone()
        return {
            "protection_event_present": bool(protection["present"] if protection else 0),
            "security_relevance": str(row["security_relevance"] if row else "unknown_context"),
            "enforcement_eligible": bool(row["enforcement_eligible"] if row else 0),
            "eligibility_reason": str(row["eligibility_reason"] if row else "Insufficient observation context"),
        }

    @staticmethod
    def _bool_db(value: bool | None) -> int | None:
        return None if value is None else int(value)

    def _insert_provider_row(
        self,
        connection: sqlite3.Connection,
        result: ProviderResult,
        *,
        table: str = "reputation_provider_results",
    ) -> None:
        if table not in {"reputation_provider_results", "reputation_provider_results_r14_new"}:
            raise ValueError("Invalid provider result table")
        connection.execute(
            f"""
            INSERT INTO {table}(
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
            """,  # nosec B608: fixed SQL fragments; values are bound separately
            (
                result.ip, result.provider, result.checked_at, result.expires_at,
                result.status, result.verdict, result.risk_score, result.confidence,
                self._bool_db(result.malicious_signal), self._bool_db(result.suspicious_signal),
                self._bool_db(result.informational_signal), result.report_count,
                result.distinct_reporter_count, result.classification,
                self._bool_db(result.is_tor), self._bool_db(result.is_vpn),
                self._bool_db(result.is_hosting), self._bool_db(result.is_cdn),
                self._bool_db(result.is_known_service), result.country_code,
                legacy._address_family(result.ip), result.summary[:500],
                json.dumps(legacy.sanitize_details(result.details), separators=(",", ":"), sort_keys=True),
                result.error[:240],
            ),
        )

    @staticmethod
    def _upsert_aggregate(
        connection: sqlite3.Connection,
        ip: str,
        payload: dict[str, Any],
        now: int,
    ) -> None:
        score = payload.get("reputation_score", payload.get("score"))
        score = None if score is None else max(0, min(100, int(score)))
        risk = payload.get("reputation_risk")
        risk = None if score is None and risk is None else max(0, min(100, int(100 - score if risk is None else risk)))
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
                ip, now, now, now, score, risk,
                str(payload.get("verdict") or "unrated"),
                str(payload.get("summary") or "")[:1000],
                int(payload.get("provider_count") or 0),
                int(payload.get("malicious_count") or 0),
                int(payload.get("suspicious_count") or 0),
                int(payload.get("error_count") or 0),
                legacy._address_family(ip),
                json.dumps(payload, separators=(",", ":"), sort_keys=True),
            ),
        )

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
            self._insert_provider_row(connection, result)

    def save_aggregate(self, ip: str, payload: dict[str, Any], now: int | None = None) -> None:
        timestamp = int(now or time.time())
        self.ensure_ips([ip], now=timestamp)
        with self._connect() as connection:
            self._upsert_aggregate(connection, ip, payload, timestamp)

    def save_results_and_aggregate(
        self,
        ip: str,
        results: dict[str, ProviderResult],
        aggregate: dict[str, Any],
        *,
        now: int,
        processing_events: Iterable[dict[str, Any]] = (),
    ) -> None:
        self.ensure_ips([ip], now=now)
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            for result in results.values():
                self._insert_provider_row(connection, result)
            self._upsert_aggregate(connection, ip, aggregate, now)
            for event in processing_events:
                self._insert_processing_event(connection, ip=ip, **event)

    def record_observation(self, observation: legacy.ReputationObservation) -> bool:
        inserted = super().record_observation(observation)
        if inserted:
            item = observation.normalized()
            source_text = {
                "plex_activity": "Plex activity observed from the address",
                "caddy_request": "Caddy request observed from the address",
                "network_snapshot": "Network activity observed from the address",
                "manual_query": "Administrator requested a manual reputation lookup",
                "protection_event": "Local protection evidence observed from the address",
                "legacy_r12": "Legacy reputation record retained without observation provenance",
            }.get(item.observation_source, "Local activity observed from the address")
            self.record_processing_event(
                item.ip,
                event_type="observation",
                outcome=item.observation_source,
                message=source_text,
                event_at=item.observed_at,
                details={
                    "direction": item.direction,
                    "service_id": item.service_id,
                    "service_name": item.service_name,
                    "hostname": item.hostname,
                    "local_port": item.local_port,
                    "request_path_class": item.request_path_class,
                    "request_category": item.request_category,
                },
            )
        return inserted

    @staticmethod
    def _insert_processing_event(
        connection: sqlite3.Connection,
        *,
        ip: str,
        event_type: str,
        outcome: str,
        message: str,
        provider: str | None = None,
        event_at: int | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        connection.execute(
            """
            INSERT INTO reputation_processing_events(
                ip, provider, event_at, event_type, outcome, message, details_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ip, provider, int(event_at or time.time()),
                legacy._safe_text(event_type, 80), legacy._safe_text(outcome, 80),
                legacy._safe_text(message, 1000),
                json.dumps(legacy.sanitize_details(details or {}), separators=(",", ":"), sort_keys=True),
            ),
        )

    def record_processing_event(
        self,
        ip: str,
        *,
        event_type: str,
        outcome: str,
        message: str,
        provider: str | None = None,
        event_at: int | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        self.ensure_ips([ip], now=event_at)
        with self._connect() as connection:
            self._insert_processing_event(
                connection,
                ip=ip,
                provider=provider,
                event_at=event_at,
                event_type=event_type,
                outcome=outcome,
                message=message,
                details=details,
            )

    def update_runtime_state(
        self,
        *,
        queue_depth: int | None = None,
        oldest_queued_at: int | None = None,
        processed_increment: int = 0,
        last_processed_at: int | None = None,
        cleanup: dict[str, Any] | None = None,
        cleanup_at: int | None = None,
    ) -> None:
        assignments: list[str] = []
        values: list[Any] = []
        if queue_depth is not None:
            assignments.append("queue_depth = ?")
            values.append(max(0, int(queue_depth)))
        if oldest_queued_at is not None:
            assignments.append("oldest_queued_at = ?")
            values.append(max(0, int(oldest_queued_at)))
        if processed_increment:
            assignments.append("processed_total = processed_total + ?")
            values.append(max(0, int(processed_increment)))
        if last_processed_at is not None:
            assignments.append("last_processed_at = ?")
            values.append(max(0, int(last_processed_at)))
        if cleanup is not None:
            assignments.extend(["last_cleanup_at = ?", "last_cleanup_json = ?"])
            values.extend([
                int(cleanup_at or time.time()),
                json.dumps(legacy.sanitize_details(cleanup), separators=(",", ":"), sort_keys=True),
            ])
        if not assignments:
            return
        with self._connect() as connection:
            connection.execute(
                f"UPDATE reputation_runtime_state SET {', '.join(assignments)} WHERE singleton = 1",  # nosec B608: fixed SQL fragments; values are bound separately
                tuple(values),
            )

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
        ledger_cutoff = timestamp - max(30, int(provider_query_retention_days)) * 86400
        processing_cutoff = timestamp - max(
            PROCESSING_EVENT_RETENTION_DAYS_MINIMUM,
            int(provider_query_retention_days),
        ) * 86400
        batch = max(100, min(10000, int(batch_size)))
        affected_ips: set[str] = set()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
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
            observations_deleted = connection.total_changes - before

            before = connection.total_changes
            connection.execute("DELETE FROM reputation_provider_queries WHERE queried_at < ?", (ledger_cutoff,))
            provider_queries_deleted = connection.total_changes - before

            before = connection.total_changes
            connection.execute("DELETE FROM reputation_lookup_events WHERE event_at < ?", (ledger_cutoff,))
            lookup_events_deleted = connection.total_changes - before

            before = connection.total_changes
            connection.execute(
                """
                DELETE FROM reputation_processing_events WHERE id IN (
                    SELECT id FROM reputation_processing_events
                    WHERE event_at < ? ORDER BY event_at ASC LIMIT ?
                )
                """,
                (processing_cutoff, batch),
            )
            processing_events_deleted = connection.total_changes - before

            expired_rows = connection.execute(
                """
                SELECT pr.ip, pr.provider
                FROM reputation_provider_results pr
                JOIN reputation_ips ri ON ri.ip = pr.ip
                WHERE pr.expires_at < ? AND ri.last_seen < ?
                ORDER BY pr.expires_at ASC LIMIT ?
                """,
                (timestamp, observation_cutoff, batch),
            ).fetchall()
            before = connection.total_changes
            for row in expired_rows:
                affected_ips.add(str(row["ip"]))
                connection.execute(
                    "DELETE FROM reputation_provider_results WHERE ip = ? AND provider = ?",
                    (str(row["ip"]), str(row["provider"])),
                )
            provider_results_deleted = connection.total_changes - before

            for ip in sorted(affected_ips):
                rows = connection.execute(
                    "SELECT * FROM reputation_provider_results WHERE ip = ? ORDER BY provider",
                    (ip,),
                ).fetchall()
                aggregate = calculate_aggregate(
                    ip,
                    {str(row["provider"]): _provider_result_from_row(row) for row in rows},
                    self._local_evidence_connection(connection, ip),
                )
                self._upsert_aggregate(connection, ip, aggregate, timestamp)

        result = {
            "observations_deleted": observations_deleted,
            "provider_queries_deleted": provider_queries_deleted,
            "lookup_events_deleted": lookup_events_deleted,
            "processing_events_deleted": processing_events_deleted,
            "expired_provider_results_deleted": provider_results_deleted,
        }
        self.update_runtime_state(cleanup=result, cleanup_at=timestamp)
        return result

    def schema_version(self) -> int:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT value FROM reputation_metadata WHERE key = 'schema_version'"
            ).fetchone()
        return int(row["value"] if row else 0)

    def activity_groups(
        self,
        *,
        after_id: int = 0,
        limit: int = 50,
        filters: dict[str, Any] | None = None,
        group_window_seconds: int = ACTIVITY_GROUP_WINDOW_SECONDS,
    ) -> dict[str, Any]:
        safe_limit = max(1, min(50, int(limit)))
        cursor = max(0, int(after_id))
        normalized_filters = self._validate_activity_filters(filters or {})
        clauses = ["o.id > ?"] if cursor else []
        values: list[Any] = [cursor] if cursor else []
        fixed_columns = {
            "direction": "o.direction",
            "address_family": "ri.address_family",
            "observation_source": "o.observation_source",
            "verdict": "ri.verdict",
        }
        for key, column in fixed_columns.items():
            selected = normalized_filters.get(key)
            if selected:
                placeholders = ",".join("?" for _ in selected)
                clauses.append(f"{column} IN ({placeholders})")
                values.extend(selected)
        services = normalized_filters.get("service")
        if services:
            placeholders = ",".join("?" for _ in services)
            clauses.append(f"(o.service_id IN ({placeholders}) OR o.service_name IN ({placeholders}))")
            values.extend(services)
            values.extend(services)
        providers = normalized_filters.get("provider")
        if providers:
            placeholders = ",".join("?" for _ in providers)
            clauses.append(
                f"EXISTS (SELECT 1 FROM reputation_provider_results fp WHERE fp.ip = o.ip AND fp.provider IN ({placeholders}))"  # nosec B608: fixed SQL fragments; values are bound separately
            )
            values.extend(providers)
        eligibility = normalized_filters.get("enforcement_eligible")
        if eligibility:
            desired = 1 if "true" in eligibility and "false" not in eligibility else 0
            if len(eligibility) == 1:
                clauses.append("ri.enforcement_eligible = ?")
                values.append(desired)
        states = normalized_filters.get("provider_state")
        if states:
            state_clauses: list[str] = []
            now = int(time.time())
            for state in states:
                if state == "pending":
                    state_clauses.append("ri.last_checked = 0")
                elif state == "fresh":
                    state_clauses.append("ri.last_checked >= ?")
                    values.append(now - 15)
                elif state == "cached":
                    state_clauses.append(
                        "EXISTS (SELECT 1 FROM reputation_provider_results ps WHERE ps.ip = o.ip AND ps.expires_at > ?)"
                    )
                    values.append(now)
                elif state == "provider_error":
                    state_clauses.append(
                        "EXISTS (SELECT 1 FROM reputation_provider_results ps WHERE ps.ip = o.ip AND ps.status IN ('error','rate_limited'))"
                    )
                elif state == "not_applicable":
                    state_clauses.append(
                        "EXISTS (SELECT 1 FROM reputation_provider_results ps WHERE ps.ip = o.ip AND ps.status = 'not_applicable')"
                    )
                elif state == "disabled":
                    state_clauses.append(
                        "EXISTS (SELECT 1 FROM reputation_provider_results ps WHERE ps.ip = o.ip AND ps.status = 'disabled')"
                    )
            if state_clauses:
                clauses.append("(" + " OR ".join(state_clauses) + ")")
        where = "WHERE " + " AND ".join(clauses) if clauses else ""
        raw_limit = min(2000, max(safe_limit * 20, safe_limit))
        ordering = "ASC" if cursor else "DESC"
        query = f"""
            SELECT o.*, ri.address_family, ri.last_checked, ri.score, ri.reputation_risk,
                   ri.verdict, ri.summary, ri.enforcement_eligible, ri.security_relevance,
                   ri.eligibility_reason, ri.provider_count, ri.error_count,
                   (SELECT COUNT(*) FROM reputation_provider_results px WHERE px.ip = o.ip AND px.status = 'not_applicable') AS not_applicable_count,
                   (SELECT MAX(expires_at) FROM reputation_provider_results px WHERE px.ip = o.ip) AS newest_expiry
            FROM reputation_observations o
            JOIN reputation_ips ri ON ri.ip = o.ip
            {where}
            ORDER BY o.id {ordering}
            LIMIT ?
        """  # nosec B608: fixed SQL fragments; values are bound separately
        values.append(raw_limit)
        with self._connect() as connection:
            rows = connection.execute(query, tuple(values)).fetchall()
        groups: dict[tuple[Any, ...], dict[str, Any]] = {}
        window = max(15, min(600, int(group_window_seconds)))
        now = int(time.time())
        for row in rows:
            bucket = int(row["observed_at"]) // window
            state = self._activity_provider_state(row, now)
            fingerprint = (
                str(row["ip"]), str(row["observation_source"]), str(row["direction"]),
                str(row["service_id"] or ""), str(row["hostname"] or ""),
                str(row["request_path_class"] or ""), str(row["request_category"] or ""),
                state, bucket,
            )
            item = groups.get(fingerprint)
            event = legacy._observation_row(row)
            # Live polling is a bounded summary feed. Provider-specific and
            # observation-specific details remain available from the selected-IP
            # detail APIs, but are intentionally excluded from list responses.
            event.pop("details", None)
            if item is None:
                item = {
                    "group_id": ":".join(str(part) for part in fingerprint[:-1]) + f":{bucket}",
                    "first_event_id": int(row["id"]),
                    "last_event_id": int(row["id"]),
                    "first_observed": int(row["observed_at"]),
                    "last_observed": int(row["observed_at"]),
                    "observation_count": 0,
                    "ip": str(row["ip"]),
                    "address_family": str(row["address_family"]),
                    "observation_source": str(row["observation_source"]),
                    "direction": str(row["direction"]),
                    "service_id": str(row["service_id"] or ""),
                    "service_name": str(row["service_name"] or ""),
                    "hostname": str(row["hostname"] or ""),
                    "local_port": None if row["local_port"] is None else int(row["local_port"]),
                    "request_path_class": str(row["request_path_class"] or ""),
                    "request_category": str(row["request_category"] or ""),
                    "provider_state": state,
                    "aggregate_verdict": str(row["verdict"] or "unrated"),
                    "reputation_score": None if row["score"] is None else int(row["score"]),
                    "reputation_risk": None if row["reputation_risk"] is None else int(row["reputation_risk"]),
                    "enforcement_eligible": bool(row["enforcement_eligible"]),
                    "security_relevance": str(row["security_relevance"]),
                    "eligibility_reason": str(row["eligibility_reason"]),
                    "summary": str(row["summary"]),
                    "recent_events": [],
                }
                groups[fingerprint] = item
            item["observation_count"] += 1
            item["first_event_id"] = min(item["first_event_id"], int(row["id"]))
            item["last_event_id"] = max(item["last_event_id"], int(row["id"]))
            item["first_observed"] = min(item["first_observed"], int(row["observed_at"]))
            item["last_observed"] = max(item["last_observed"], int(row["observed_at"]))
            if len(item["recent_events"]) < 5:
                item["recent_events"].append(event)
        all_groups = list(groups.values())
        for item in all_groups:
            item["recent_events"].sort(key=lambda event: int(event.get("observed_at") or 0))
        has_more = len(all_groups) > safe_limit or len(rows) >= raw_limit
        if cursor:
            # Incremental reads return the earliest unseen groups first so the
            # cursor never skips a burst larger than the requested page size.
            all_groups.sort(key=lambda item: (item["last_event_id"], item["last_observed"]))
            output = all_groups[:safe_limit]
        else:
            # Select the newest bounded window, then present it oldest to newest
            # so five-second polling can append new activity at the bottom.
            all_groups.sort(key=lambda item: (item["last_event_id"], item["last_observed"]), reverse=True)
            output = list(reversed(all_groups[:safe_limit]))
        next_cursor = max([cursor, *(int(item["last_event_id"]) for item in output)])
        return {
            "items": output,
            "next_cursor": next_cursor,
            "has_more": has_more,
            "group_window_seconds": window,
            "poll_after_seconds": 5,
            "observe_only": True,
            "enforcement_enabled": False,
        }

    @staticmethod
    def _activity_provider_state(row: sqlite3.Row, now: int) -> str:
        if int(row["last_checked"] or 0) == 0:
            return "pending"
        if int(row["error_count"] or 0) > 0 and int(row["provider_count"] or 0) == 0:
            return "provider_error"
        if int(row["not_applicable_count"] or 0) > 0 and int(row["provider_count"] or 0) == 0:
            return "not_applicable"
        if int(row["last_checked"] or 0) >= now - 15:
            return "fresh"
        if int(row["newest_expiry"] or 0) > now:
            return "cached"
        return "pending"

    @staticmethod
    def _validate_activity_filters(filters: dict[str, Any]) -> dict[str, list[str]]:
        output: dict[str, list[str]] = {}
        for key, raw in filters.items():
            if raw in (None, "", []):
                continue
            values = raw if isinstance(raw, (list, tuple, set)) else [raw]
            cleaned = [legacy._safe_text(value, 160).lower() for value in values if legacy._safe_text(value, 160)]
            if key in ACTIVITY_FILTERS:
                invalid = sorted(set(cleaned) - set(ACTIVITY_FILTERS[key]))
                if invalid:
                    raise ValueError(f"Invalid {key} filter: {', '.join(invalid)}")
            elif key == "provider":
                invalid = sorted(set(cleaned) - set(legacy.PROVIDERS))
                if invalid:
                    raise ValueError(f"Invalid provider filter: {', '.join(invalid)}")
            elif key == "service":
                pass
            else:
                raise ValueError(f"Unsupported activity filter: {key}")
            output[key] = sorted(set(cleaned))
        return output

    def ip_details(self, ip: object, *, observation_limit: int = 100) -> dict[str, Any]:
        address = legacy.normalize_public_ip(ip)
        base = self.get_ip(address)
        if base is None:
            raise ValueError("The address has not been observed by EdgeWatch")
        safe_limit = max(1, min(250, int(observation_limit)))
        with self._connect() as connection:
            observations = connection.execute(
                "SELECT * FROM reputation_observations WHERE ip = ? ORDER BY observed_at DESC, id DESC LIMIT ?",
                (address, safe_limit),
            ).fetchall()
            facets = {
                "observation_sources": connection.execute(
                    "SELECT observation_source AS value, COUNT(*) AS count FROM reputation_observations WHERE ip = ? GROUP BY observation_source ORDER BY count DESC, value",
                    (address,),
                ).fetchall(),
                "directions": connection.execute(
                    "SELECT direction AS value, COUNT(*) AS count FROM reputation_observations WHERE ip = ? GROUP BY direction ORDER BY count DESC, value",
                    (address,),
                ).fetchall(),
                "services": connection.execute(
                    "SELECT COALESCE(NULLIF(service_name,''), NULLIF(service_id,''), 'Unknown service') AS value, COUNT(*) AS count FROM reputation_observations WHERE ip = ? GROUP BY value ORDER BY count DESC, value",
                    (address,),
                ).fetchall(),
                "hostnames": connection.execute(
                    "SELECT hostname AS value, COUNT(*) AS count FROM reputation_observations WHERE ip = ? AND hostname <> '' GROUP BY hostname ORDER BY count DESC, value",
                    (address,),
                ).fetchall(),
                "ports": connection.execute(
                    "SELECT CAST(local_port AS TEXT) AS value, COUNT(*) AS count FROM reputation_observations WHERE ip = ? AND local_port IS NOT NULL GROUP BY local_port ORDER BY count DESC, local_port",
                    (address,),
                ).fetchall(),
                "request_categories": connection.execute(
                    "SELECT COALESCE(NULLIF(request_path_class,''), NULLIF(request_category,''), 'Unclassified') AS value, COUNT(*) AS count FROM reputation_observations WHERE ip = ? GROUP BY value ORDER BY count DESC, value",
                    (address,),
                ).fetchall(),
            }
        providers = [
            {
                key: value
                for key, value in provider.items()
                if key != "details" or value
            }
            for provider in base.get("providers", [])
        ]
        return {
            "ip": address,
            "address_family": base.get("address_family"),
            "first_seen": base.get("first_seen"),
            "last_seen": base.get("last_seen"),
            "first_observed": base.get("first_observed"),
            "last_observed": base.get("last_observed"),
            "observation_count": base.get("observation_count"),
            "local_observation_facets": {
                key: [{"value": str(row["value"]), "count": int(row["count"])} for row in rows]
                for key, rows in facets.items()
            },
            "recent_observations": [legacy._observation_row(row) for row in observations],
            "external_provider_evidence": providers,
            "aggregate_interpretation": {
                "reputation_score": base.get("reputation_score"),
                "reputation_risk": base.get("reputation_risk"),
                "verdict": base.get("verdict"),
                "summary": base.get("summary"),
                "last_checked": base.get("last_checked"),
                "provider_count": base.get("provider_count"),
                "malicious_count": base.get("malicious_count"),
                "suspicious_count": base.get("suspicious_count"),
                "provider_disagreements": base.get("provider_disagreements", []),
            },
            "enforcement_metadata": {
                "security_relevance": base.get("security_relevance"),
                "enforcement_eligible": bool(base.get("enforcement_eligible")),
                "eligibility_reason": base.get("eligibility_reason"),
                "observe_only": True,
                "enforcement_enabled": False,
            },
        }

    def ip_timeline(self, ip: object, *, limit: int = 100) -> dict[str, Any]:
        address = legacy.normalize_public_ip(ip)
        safe_limit = max(1, min(250, int(limit)))
        with self._connect() as connection:
            events = connection.execute(
                """
                SELECT id, event_at, event_type, outcome, provider, message, details_json
                FROM reputation_processing_events
                WHERE ip = ? ORDER BY event_at DESC, id DESC LIMIT ?
                """,
                (address, safe_limit),
            ).fetchall()
            aggregate = connection.execute(
                "SELECT score, reputation_risk, verdict, last_checked, enforcement_eligible, eligibility_reason FROM reputation_ips WHERE ip = ?",
                (address,),
            ).fetchone()
        items = [
            {
                "id": int(row["id"]),
                "event_at": int(row["event_at"]),
                "event_type": str(row["event_type"]),
                "outcome": str(row["outcome"]),
                "provider": str(row["provider"] or ""),
                "message": str(row["message"]),
                "details": legacy._json_object(row["details_json"]),
            }
            for row in reversed(events)
        ]
        if aggregate is not None:
            items.append(
                {
                    "id": 0,
                    "event_at": int(aggregate["last_checked"] or time.time()),
                    "event_type": "aggregate",
                    "outcome": str(aggregate["verdict"] or "unrated"),
                    "provider": "",
                    "message": (
                        "Aggregate reputation score calculated as "
                        + (str(aggregate["score"]) if aggregate["score"] is not None else "unknown")
                        + "."
                    ),
                    "details": {
                        "reputation_score": None if aggregate["score"] is None else int(aggregate["score"]),
                        "reputation_risk": None if aggregate["reputation_risk"] is None else int(aggregate["reputation_risk"]),
                    },
                }
            )
            items.append(
                {
                    "id": 0,
                    "event_at": int(aggregate["last_checked"] or time.time()),
                    "event_type": "eligibility",
                    "outcome": "eligible" if aggregate["enforcement_eligible"] else "not_eligible",
                    "provider": "",
                    "message": str(aggregate["eligibility_reason"]),
                    "details": {"enforcement_eligible": bool(aggregate["enforcement_eligible"])},
                }
            )
        items.append(
            {
                "id": 0,
                "event_at": int(time.time()),
                "event_type": "safety_boundary",
                "outcome": "observe_only",
                "provider": "",
                "message": "The reputation subsystem did not take an enforcement action. Any influence is evaluated separately by Intelligent Blocking using qualifying local evidence.",
                "details": {"observe_only": True, "enforcement_enabled": False},
            }
        )
        return {
            "ip": address,
            "items": items[-safe_limit:],
            "observe_only": True,
            "enforcement_enabled": False,
        }

    def provider_health_rows(self) -> dict[str, dict[str, Any]]:
        start_of_day = int(time.time()) // 86400 * 86400
        with self._connect() as connection:
            query_rows = connection.execute(
                "SELECT provider, COUNT(*) AS count FROM reputation_provider_queries WHERE queried_at >= ? GROUP BY provider",
                (start_of_day,),
            ).fetchall()
            event_rows = connection.execute(
                "SELECT provider, outcome, COUNT(*) AS count, MAX(event_at) AS latest FROM reputation_lookup_events WHERE event_at >= ? GROUP BY provider, outcome",
                (start_of_day,),
            ).fetchall()
            result_rows = connection.execute(
                """
                SELECT provider,
                       SUM(CASE WHEN status IN ('ok','listed','not_listed') THEN 1 ELSE 0 END) AS successes,
                       SUM(CASE WHEN status = 'not_found' THEN 1 ELSE 0 END) AS not_found,
                       SUM(CASE WHEN status = 'not_applicable' THEN 1 ELSE 0 END) AS not_applicable,
                       SUM(CASE WHEN status = 'error' THEN 1 ELSE 0 END) AS errors,
                       SUM(CASE WHEN status = 'rate_limited' THEN 1 ELSE 0 END) AS rate_limited,
                       MAX(CASE WHEN status IN ('ok','listed','not_listed') THEN checked_at ELSE 0 END) AS last_success,
                       MAX(CASE WHEN status = 'error' THEN checked_at ELSE 0 END) AS last_error_at,
                       MAX(CASE WHEN status = 'error' THEN error ELSE '' END) AS last_error,
                       MIN(checked_at) AS oldest_cached,
                       MAX(checked_at) AS newest_cached
                FROM reputation_provider_results GROUP BY provider
                """
            ).fetchall()
        output: dict[str, dict[str, Any]] = {
            provider: {
                "requests_today": 0,
                "successful_lookups": 0,
                "cache_hits": 0,
                "not_found_results": 0,
                "not_applicable_count": 0,
                "errors": 0,
                "rate_limited_count": 0,
                "last_successful_lookup": 0,
                "last_error_at": 0,
                "last_error": "",
                "oldest_cached_result": 0,
                "newest_cached_result": 0,
            }
            for provider in legacy.PROVIDERS
        }
        for row in query_rows:
            output[str(row["provider"])]["requests_today"] = int(row["count"])
        for row in event_rows:
            provider = str(row["provider"])
            if provider not in output:
                continue
            if str(row["outcome"]) == "cached":
                output[provider]["cache_hits"] += int(row["count"])
            if str(row["outcome"]) == "rate_limited":
                output[provider]["rate_limited_count"] += int(row["count"])
        for row in result_rows:
            provider = str(row["provider"])
            if provider not in output:
                continue
            output[provider].update(
                {
                    "successful_lookups": int(row["successes"] or 0),
                    "not_found_results": int(row["not_found"] or 0),
                    "not_applicable_count": int(row["not_applicable"] or 0),
                    "errors": int(row["errors"] or 0),
                    "rate_limited_count": max(output[provider]["rate_limited_count"], int(row["rate_limited"] or 0)),
                    "last_successful_lookup": int(row["last_success"] or 0),
                    "last_error_at": int(row["last_error_at"] or 0),
                    "last_error": str(row["last_error"] or "")[:240],
                    "oldest_cached_result": int(row["oldest_cached"] or 0),
                    "newest_cached_result": int(row["newest_cached"] or 0),
                }
            )
        return output

    def filter_values(self) -> dict[str, Any]:
        with self._connect() as connection:
            sources = connection.execute(
                "SELECT DISTINCT observation_source AS value FROM reputation_observations ORDER BY value"
            ).fetchall()
            services = connection.execute(
                """
                SELECT DISTINCT
                       COALESCE(NULLIF(service_name, ''), service_id) AS value
                FROM (
                    SELECT service_name, service_id
                    FROM reputation_observations
                    ORDER BY id DESC
                    LIMIT 50000
                ) AS recent
                WHERE COALESCE(NULLIF(service_name, ''), service_id) <> ''
                ORDER BY value
                LIMIT 250
                """
            ).fetchall()
        return {
            "directions": sorted(legacy.OBSERVATION_DIRECTIONS),
            "address_families": ["ipv4", "ipv6"],
            "observation_sources": [str(row["value"]) for row in sources],
            "services": [str(row["value"]) for row in services],
            "providers": list(legacy.PROVIDERS),
            "verdicts": sorted(ACTIVITY_FILTERS["verdict"]),
            "provider_states": sorted(ACTIVITY_FILTERS["provider_state"]),
            "enforcement_eligibility": ["true", "false"],
        }

    def diagnostics(self) -> dict[str, Any]:
        base = super().diagnostics()
        now = int(time.time())
        with self._connect() as connection:
            counts = connection.execute(
                """
                SELECT
                    (SELECT COUNT(*) FROM reputation_observations) AS observations,
                    (SELECT COUNT(DISTINCT ip) FROM reputation_observations) AS unique_ips,
                    (SELECT COUNT(*) FROM reputation_provider_results) AS provider_results,
                    (SELECT COUNT(*) FROM reputation_lookup_events WHERE event_at >= ?) AS recent_lookup_count,
                    (SELECT COUNT(*) FROM reputation_processing_events) AS processing_events
                """,
                (now - 3600,),
            ).fetchone()
            runtime = connection.execute("SELECT * FROM reputation_runtime_state WHERE singleton = 1").fetchone()
            metadata = {
                str(row["key"]): str(row["value"])
                for row in connection.execute("SELECT key, value FROM reputation_metadata").fetchall()
            }
            processing_rate = connection.execute(
                "SELECT COUNT(*) AS count FROM reputation_processing_events WHERE event_at >= ? AND event_type = 'provider'",
                (now - 300,),
            ).fetchone()
        db_size = 0
        for suffix in ("", "-wal", "-shm"):
            candidate = Path(str(self.path) + suffix)
            if candidate.exists():
                db_size += candidate.stat().st_size
        base.update(
            {
                "pending_queue_depth": int(runtime["queue_depth"] if runtime else 0),
                "oldest_queued_item": int(runtime["oldest_queued_at"] if runtime else 0),
                "processing_rate_per_minute": round(int(processing_rate["count"] or 0) / 5, 2),
                "recent_lookup_count": int(counts["recent_lookup_count"] or 0),
                "observation_count": int(counts["observations"] or 0),
                "unique_ip_count": int(counts["unique_ips"] or 0),
                "provider_result_count": int(counts["provider_results"] or 0),
                "ui_activity_event_count": int(counts["processing_events"] or 0),
                "database_size_bytes": db_size,
                "last_cleanup": int(runtime["last_cleanup_at"] if runtime else 0),
                "last_cleanup_result": legacy._json_object(runtime["last_cleanup_json"] if runtime else "{}"),
                "schema_version": int(metadata.get("schema_version", 0)),
                "observe_only": metadata.get("observe_only", "true") == "true",
                "enforcement_enabled": metadata.get("enforcement_enabled", "false") == "true",
                "retention_bounded": True,
            }
        )
        return base


class ReputationEngine(legacy.ReputationEngine):
    storage: ReputationStorage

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
            raise RuntimeError(f"AbuseIPDB returned HTTP {status}: {legacy._api_error(payload)}")
        return normalize_provider_result(
            ip=ip,
            provider="abuseipdb",
            checked_at=now,
            expires_at=now + self.config.cache_seconds,
            status="ok",
            details=payload,
        )

    def _query_greynoise(self, ip: str, now: int) -> ProviderResult:
        if legacy._address_family(ip) != "ipv4":
            raise RuntimeError("GreyNoise Community IPv6 lookup reached the transport boundary")
        headers = {"key": self.secrets.greynoise_api_key} if self.secrets.greynoise_api_key else {}
        status, payload = self.transport(
            f"https://api.greynoise.io/v3/community/{urllib.parse.quote(ip, safe='')}",
            headers,
            self.config.lookup_timeout_seconds,
        )
        if status == 404:
            return normalize_provider_result(
                ip=ip,
                provider="greynoise",
                checked_at=now,
                expires_at=now + self.config.cache_seconds,
                status="not_found",
                details={},
            )
        if status != 200:
            raise RuntimeError(f"GreyNoise returned HTTP {status}: {legacy._api_error(payload)}")
        return normalize_provider_result(
            ip=ip,
            provider="greynoise",
            checked_at=now,
            expires_at=now + self.config.cache_seconds,
            status="ok",
            details=payload,
        )

    def _error_result(self, ip: str, provider: str, now: int, detail: str) -> ProviderResult:
        return ProviderResult(
            ip=ip,
            provider=provider,
            checked_at=now,
            expires_at=now + self.config.error_cache_seconds,
            status="error",
            verdict="unknown",
            risk_score=None,
            summary="Provider lookup failed",
            details={},
            error=detail[:240],
        )

    def query_ip(
        self,
        ip: object,
        *,
        force: bool = False,
        providers: list[str] | tuple[str, ...] | None = None,
        record_manual: bool = True,
    ) -> dict[str, Any]:
        address = legacy.normalize_public_ip(ip)
        now = int(time.time())
        if record_manual:
            self.storage.record_observation(
                legacy.ReputationObservation(
                    ip=address,
                    observed_at=now,
                    observation_source="manual_query",
                    direction="manual",
                    snapshot_reference=f"manual:{now}:{address}",
                )
            )
        else:
            self.storage.ensure_ips([address], now=now)
        requested_source = legacy.PROVIDERS if providers is None else providers
        requested = list(dict.fromkeys(name for name in requested_source if name in legacy.PROVIDERS))
        if not requested:
            raise ValueError("At least one supported reputation provider is required")
        configured = self.provider_configuration()
        results: dict[str, ProviderResult] = {}
        to_query: list[str] = []
        processing_events: list[dict[str, Any]] = []

        for name in requested:
            decision = self.provider_eligibility(name, address, force=force, now=now)
            state = str(decision["state"])
            if state != "not_applicable":
                self.storage.record_lookup_event(name, address, state, now)
            if state == "disabled":
                results[name] = ProviderResult(
                    address, name, now, now + self.config.error_cache_seconds,
                    "disabled", "unknown", None, "Provider is disabled", {},
                )
                processing_events.append({
                    "provider": name, "event_type": "provider", "outcome": "disabled",
                    "message": f"{name} is disabled.", "event_at": now,
                })
                continue
            if state == "not_configured":
                results[name] = ProviderResult(
                    address, name, now, now + self.config.error_cache_seconds,
                    "not_configured", "unknown", None,
                    "Required provider credential is not configured", {},
                )
                processing_events.append({
                    "provider": name, "event_type": "provider", "outcome": "not_configured",
                    "message": f"{name} credential is not configured.", "event_at": now,
                })
                continue
            if state == "not_applicable":
                result = normalize_provider_result(
                    ip=address,
                    provider=name,
                    checked_at=now,
                    expires_at=now + self.config.cache_seconds,
                    status="not_applicable",
                    details={},
                )
                results[name] = result
                processing_events.append({
                    "provider": name, "event_type": "provider", "outcome": "not_applicable",
                    "message": f"{name} is not applicable to {legacy._address_family(address).upper()} and no provider request was sent.",
                    "event_at": now,
                })
                continue
            if state == "cached":
                cached = self.storage.provider_result(address, name)
                if cached is not None:
                    results[name] = ProviderResult(**{**cached.__dict__, "cached": True})
                    processing_events.append({
                        "provider": name, "event_type": "provider", "outcome": "cached",
                        "message": f"Cached {name} result used.", "event_at": now,
                    })
                continue
            if state == "rate_limited":
                results[name] = ProviderResult(
                    address, name, now, now + self.config.error_cache_seconds,
                    "rate_limited", "unknown", None,
                    "EdgeWatch local daily query safety limit reached",
                    {"daily_query_limit": configured[name].daily_query_limit},
                )
                processing_events.append({
                    "provider": name, "event_type": "provider", "outcome": "rate_limited",
                    "message": f"{name} local daily query limit was reached.", "event_at": now,
                })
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
                processing_events.append({
                    "provider": name, "event_type": "provider", "outcome": "rate_limited",
                    "message": f"{name} local daily query limit was reached.", "event_at": now,
                })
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
                        raw_result = future.result()
                    except Exception as exc:
                        raw_result = self._error_result(address, name, now, str(exc))
                    # R13 providers other than the two explicitly normalized in
                    # R14 still return the compatible dataclass shape. Convert
                    # them into the R14 nullable model before storage.
                    if not isinstance(raw_result, ProviderResult):
                        raw_result = ProviderResult(**raw_result.__dict__)
                    results[name] = raw_result
                    outcome = raw_result.status
                    self.storage.record_lookup_event(name, address, outcome, now)
                    processing_events.append({
                        "provider": name,
                        "event_type": "provider",
                        "outcome": outcome,
                        "message": (
                            f"{name} lookup completed: {raw_result.summary}."
                            if raw_result.status not in {"error", "rate_limited"}
                            else f"{name} lookup failed: {raw_result.error or raw_result.summary}."
                        ),
                        "event_at": now,
                    })

        aggregate_results = dict(results)
        for name, provider in configured.items():
            if name in aggregate_results or not provider.enabled:
                continue
            cached = self.storage.provider_result(address, name)
            if cached is not None:
                aggregate_results[name] = cached

        aggregate = self._aggregate(address, aggregate_results)
        processing_events.extend(
            [
                {
                    "event_type": "aggregate",
                    "outcome": str(aggregate["verdict"]),
                    "message": (
                        "Aggregate reputation score calculated as "
                        + (str(aggregate["reputation_score"]) if aggregate["reputation_score"] is not None else "unknown")
                        + "."
                    ),
                    "event_at": now,
                    "details": {
                        "reputation_score": aggregate["reputation_score"],
                        "reputation_risk": aggregate["reputation_risk"],
                    },
                },
                {
                    "event_type": "safety_boundary",
                    "outcome": "observe_only",
                    "message": "The reputation subsystem did not take an enforcement action. Any influence is evaluated separately by Intelligent Blocking using qualifying local evidence.",
                    "event_at": now,
                    "details": {"observe_only": True, "enforcement_enabled": False},
                },
            ]
        )
        # One database transaction stores all provider results and the rebuilt
        # aggregate, eliminating partially updated normalized evidence.
        self.storage.save_results_and_aggregate(
            address,
            results,
            aggregate,
            now=now,
            processing_events=processing_events,
        )
        stored = self.storage.get_ip(address) or {}
        stored.update(aggregate)
        stored["requested_providers"] = requested
        stored["observe_only"] = True
        stored["enforcement_enabled"] = False
        return stored

    def _aggregate(self, ip: str, results: dict[str, ProviderResult]) -> dict[str, Any]:
        return calculate_aggregate(ip, results, self.storage.local_evidence(ip))

    def provider_health(self) -> dict[str, Any]:
        metrics = self.storage.provider_health_rows()
        rows: list[dict[str, Any]] = []
        for name, provider in self.provider_configuration().items():
            capability = legacy.PROVIDER_CAPABILITIES[name]
            rows.append(
                {
                    "provider": name,
                    "display_name": {
                        "abuseipdb": "AbuseIPDB",
                        "greynoise": "GreyNoise Community",
                        "spamhaus": "Spamhaus DQS",
                        "virustotal": "VirusTotal",
                    }.get(name, name),
                    "enabled": bool(provider.enabled),
                    "credential_configured": bool(self.provider_key(name)),
                    "credential_required": capability.requires_api_key,
                    "supported_address_families": [
                        family for family, supported in (
                            ("ipv4", capability.supports_ipv4),
                            ("ipv6", capability.supports_ipv6),
                        ) if supported
                    ],
                    "configured_daily_local_limit": int(provider.daily_query_limit),
                    **metrics[name],
                }
            )
        return {
            "providers": rows,
            "observe_only": True,
            "enforcement_enabled": False,
        }

    def status(
        self,
        recent_limit: int = 25,
        *,
        include_history: bool = True,
    ) -> dict[str, Any]:
        payload = super().status(
            recent_limit=recent_limit,
            include_history=include_history,
        )
        if include_history and payload["diagnostics"]:
            payload["provider_health"] = self.provider_health()["providers"]
        else:
            payload["provider_health"] = {}
        payload["schema_version"] = REPUTATION_SCHEMA_VERSION
        payload["mode"] = "observe_only"
        payload["enforcement_enabled"] = False
        return payload


class ReputationProbe:
    """Nonblocking observe-only enrichment worker with operational queue state."""

    def __init__(self, engine: ReputationEngine):
        self.engine = engine
        self._queue: queue.Queue[tuple[str, int] | None] = queue.Queue(maxsize=engine.config.queue_limit)
        self._queued: dict[str, int] = {}
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stopped = threading.Event()
        self._last_cleanup = 0
        self.engine.storage.update_runtime_state(queue_depth=0, oldest_queued_at=0)
        if engine.config.enabled:
            self._thread = threading.Thread(target=self._run, name="edgewatch-reputation-probe", daemon=True)
            self._thread.start()

    def _publish_queue_state(self) -> None:
        with self._lock:
            depth = len(self._queued)
            oldest = min(self._queued.values()) if self._queued else 0
        self.engine.storage.update_runtime_state(queue_depth=depth, oldest_queued_at=oldest)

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
        queued_at = int(now or time.time())
        for ip in sorted(ips):
            if not self.engine.needs_enrichment(ip, now=now):
                continue
            with self._lock:
                if ip in self._queued:
                    continue
                self._queued[ip] = queued_at
            try:
                self._queue.put_nowait((ip, queued_at))
            except queue.Full:
                with self._lock:
                    self._queued.pop(ip, None)
                LOGGER.warning("reputation queue is full; deferred enrichment for %s", ip)
                break
        self._publish_queue_state()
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
                item = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue
            if item is None:
                self._queue.task_done()
                break
            ip, _queued_at = item
            completed_at = int(time.time())
            try:
                self.engine.query_ip(ip, record_manual=False)
            except Exception:
                LOGGER.exception("reputation lookup failed for %s", ip)
            finally:
                with self._lock:
                    self._queued.pop(ip, None)
                self._queue.task_done()
                self.engine.storage.update_runtime_state(
                    processed_increment=1,
                    last_processed_at=completed_at,
                )
                self._publish_queue_state()
            if self.engine.config.worker_interval_seconds > 0:
                self._stopped.wait(self.engine.config.worker_interval_seconds)

    def close(self, timeout: float = 2.0) -> None:
        self._stopped.set()
        if self._thread is None:
            return
        with contextlib.suppress(queue.Full):
            self._queue.put_nowait(None)
        self._thread.join(timeout=timeout)
        self._publish_queue_state()


def _caddy_context(activity: dict[str, Any]) -> tuple[int | None, str, str]:
    host = legacy._safe_hostname(activity.get("host"))
    kind = str(activity.get("kind") or "").lower()
    scheme = str(activity.get("scheme") or "").lower()
    explicit_port = legacy._safe_port(activity.get("listener_port") or activity.get("local_port"))
    if explicit_port is not None:
        port = explicit_port
    elif scheme == "https" or bool(activity.get("tls")) or kind in {"https", "plex", "edgewatch"}:
        port = 443
    elif scheme == "http":
        port = 80
    else:
        port = None
    explicit_id = legacy._slug(activity.get("service_id"))
    site = str(activity.get("site") or "")
    label = str(activity.get("label") or "")
    if explicit_id:
        service_id = explicit_id
    elif kind == "edgewatch" or "edgewatch" in site.lower() or "edgewatch" in label.lower() or host.endswith(".edgewatch.cc"):
        service_id = "edgewatch"
    elif kind.startswith("plex") or "plex" in site.lower() or "plex" in label.lower():
        service_id = "plex"
    else:
        service_id = legacy._slug(site or label or kind or host)
    if service_id == "edgewatch":
        service_name = "EdgeWatch dashboard"
    elif service_id == "plex":
        service_name = label or "Plex media service"
    else:
        service_name = legacy._safe_text(label or site or kind or host or "HTTPS service", 160)
    return port, service_id, service_name


def observations_from_snapshot(snapshot: dict[str, Any], now: int | None = None) -> list[legacy.ReputationObservation]:
    # Start with the proven R13 network and protection observations. Replace
    # only Caddy-derived rows so request context can never borrow a socket port
    # merely because the remote IP is the same.
    original = legacy._R13_OBSERVATIONS_FROM_SNAPSHOT(snapshot, now=now)
    output = [item for item in original if item.observation_source not in {"caddy_request", "plex_activity"}]
    timestamp = int(now or snapshot.get("ts") or time.time())
    network = snapshot.get("network") if isinstance(snapshot.get("network"), dict) else {}
    connections = network.get("connections") if isinstance(network.get("connections"), dict) else {}
    rows = []
    for key in ("public_peers", "recent_public_peers"):
        candidate = connections.get(key)
        if isinstance(candidate, list):
            rows.extend(row for row in candidate if isinstance(row, dict))
    seen: set[tuple[str, int, str, str]] = set()
    for peer in rows:
        activity = peer.get("activity") if isinstance(peer.get("activity"), dict) else None
        if not activity:
            continue
        try:
            ip = legacy.normalize_public_ip(peer.get("ip"))
        except ValueError:
            continue
        activity_ts = int(activity.get("ts") or timestamp)
        host = legacy._safe_hostname(activity.get("host"))
        path_class = legacy.classify_request_path(activity.get("path"))
        key = (ip, activity_ts, host, path_class)
        if key in seen:
            continue
        seen.add(key)
        kind = str(activity.get("kind") or "")
        source = "plex_activity" if kind.startswith("plex") else "caddy_request"
        threat = activity.get("threat") if isinstance(activity.get("threat"), dict) else {}
        category = str(threat.get("category") or threat.get("primary_category") or kind)
        protection = connections.get("protection") if isinstance(connections.get("protection"), dict) else {}
        protection_ips = {
            str(row.get("ip"))
            for row in protection.get("recent_actions", [])
            if isinstance(row, dict) and row.get("ip")
        }
        protection_present = ip in protection_ips or bool(threat.get("protection_rule") or threat.get("matched_rule"))
        local_port, service_id, service_name = _caddy_context(activity)
        output.append(
            legacy.ReputationObservation(
                ip=ip,
                observed_at=activity_ts,
                observation_source=source,
                direction="inbound",
                local_port=local_port,
                remote_port=None,
                protocol="tcp",
                service_id=service_id,
                service_name=service_name,
                process_name="caddy",
                hostname=host,
                request_method=legacy._safe_text(activity.get("method"), 16),
                request_path_class=path_class,
                request_category=legacy._safe_text(category, 120),
                request_status=legacy._safe_status(activity.get("status")),
                protection_event_present=protection_present,
                snapshot_reference=(
                    f"caddy:{activity_ts}:{ip}:{legacy._slug(activity.get('site'))}:"
                    f"{local_port or 0}:{legacy._slug(host)}:{legacy._slug(path_class)}"
                ),
                details={
                    "activity_kind": kind,
                    "scheme": str(activity.get("scheme") or ""),
                    "threat_severity": threat.get("severity"),
                },
            )
        )
    return output

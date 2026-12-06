from __future__ import annotations

import json
import sqlite3
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path

from edgewatch.config import ReputationConfig, ReputationProviderConfig, ReputationSecrets
from edgewatch.reputation import (
    PROVIDER_CAPABILITIES,
    ProviderResult,
    ReputationEngine,
    ReputationObservation,
    ReputationProbe,
    ReputationStorage,
    observations_from_snapshot,
    observed_public_ips,
)


class RecordingTransport:
    def __init__(self, *, malicious: set[str] | None = None, suspicious: set[str] | None = None):
        self.calls: list[str] = []
        self.malicious = malicious or set()
        self.suspicious = suspicious or set()

    def __call__(self, url: str, headers: dict[str, str], timeout: float):
        self.calls.append(url)
        if "abuseipdb.com" in url:
            score = 100 if "abuseipdb" in self.malicious else 60 if "abuseipdb" in self.suspicious else 0
            return 200, {
                "data": {
                    "abuseConfidenceScore": score,
                    "totalReports": 8 if score else 0,
                    "numDistinctUsers": 5 if score else 0,
                    "usageType": "Data Center/Web Hosting/Transit",
                    "countryCode": "US",
                }
            }
        if "greynoise.io" in url:
            classification = (
                "malicious"
                if "greynoise" in self.malicious
                else "benign"
                if "greynoise" not in self.suspicious
                else "unknown"
            )
            return 200, {
                "noise": bool(self.malicious or self.suspicious),
                "riot": False,
                "classification": classification,
                "name": "scanner",
                "last_seen": "2026-07-15",
            }
        if "spamhaus.net" in url:
            return (
                (200, {"resp": [1004]}) if "spamhaus" in self.malicious else (404, {"detail": "not listed"})
            )
        if "virustotal.com" in url:
            malicious = 5 if "virustotal" in self.malicious else 0
            suspicious = 3 if "virustotal" in self.suspicious else 0
            return 200, {
                "data": {
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": malicious,
                            "suspicious": suspicious,
                            "harmless": 20,
                            "undetected": 60,
                        },
                        "tags": ["hosting"],
                        "country": "US",
                    }
                }
            }
        raise AssertionError(url)


def config_for(*enabled: str, daily_limit: int = 100, cache_seconds: int = 86400) -> ReputationConfig:
    enabled_set = set(enabled)

    def provider(name: str, **kwargs) -> ReputationProviderConfig:
        return ReputationProviderConfig(enabled=name in enabled_set, daily_query_limit=daily_limit, **kwargs)

    return ReputationConfig(
        enabled=True,
        cache_seconds=cache_seconds,
        error_cache_seconds=300,
        lookup_timeout_seconds=1,
        worker_interval_seconds=0,
        queue_limit=100,
        observation_retention_days=30,
        provider_query_retention_days=30,
        cleanup_interval_seconds=300,
        cleanup_batch_size=100,
        abuseipdb=provider("abuseipdb", max_age_days=90),
        greynoise=provider("greynoise"),
        spamhaus=provider("spamhaus", dataset="ZEN"),
        virustotal=provider("virustotal"),
    )


def secrets() -> ReputationSecrets:
    return ReputationSecrets(
        abuseipdb_api_key="abuse",
        greynoise_api_key="grey",
        spamhaus_dqs_key="spamhaus",
        virustotal_api_key="vt",
    )


class ReputationR13CapabilityTests(unittest.TestCase):
    def test_every_provider_declares_complete_capabilities(self) -> None:
        self.assertEqual(set(PROVIDER_CAPABILITIES), {"abuseipdb", "greynoise", "spamhaus", "virustotal"})
        for capability in PROVIDER_CAPABILITIES.values():
            payload = capability.to_dict()
            self.assertEqual(
                set(payload),
                {
                    "supports_ipv4",
                    "supports_ipv6",
                    "requires_api_key",
                    "supports_anonymous_access",
                    "supports_forced_refresh",
                    "default_cache_seconds",
                    "default_error_cache_seconds",
                },
            )

    def test_greynoise_ipv6_is_not_applicable_without_external_call_or_quota(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            transport = RecordingTransport()
            storage = ReputationStorage(Path(folder) / "reputation.db")
            engine = ReputationEngine(config_for("greynoise"), secrets(), storage, transport=transport)
            first = engine.query_ip("2606:4700:4700::1111", providers=["greynoise"])
            second = engine.query_ip("2606:4700:4700::1111", providers=["greynoise"], force=True)
            self.assertEqual(transport.calls, [])
            self.assertEqual(first["providers"][0]["status"], "not_applicable")
            self.assertEqual(first["providers"][0]["summary"], "Provider does not support IPv6 lookups")
            self.assertEqual(
                first["providers"][0]["expires_at"] - first["providers"][0]["checked_at"],
                engine.config.cache_seconds,
            )
            self.assertNotEqual(engine.config.cache_seconds, engine.config.error_cache_seconds)
            self.assertEqual(first["error_count"], 0)
            self.assertEqual(second["error_count"], 0)
            self.assertEqual(storage.query_count_since("greynoise", 0), 0)
            status = engine.status()
            self.assertEqual(status["diagnostics"]["provider_errors"], 0)
            self.assertEqual(status["diagnostics"]["not_applicable_provider_checks"], 1)

    def test_greynoise_ipv4_lookup_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            transport = RecordingTransport()
            storage = ReputationStorage(Path(folder) / "reputation.db")
            engine = ReputationEngine(config_for("greynoise"), secrets(), storage, transport=transport)
            result = engine.query_ip("8.8.8.8", providers=["greynoise"])
            self.assertEqual(len(transport.calls), 1)
            self.assertIn("api.greynoise.io/v3/community/8.8.8.8", transport.calls[0])
            self.assertEqual(result["providers"][0]["status"], "ok")
            self.assertEqual(storage.query_count_since("greynoise", 0), 1)

    def test_abuseipdb_ipv6_uses_supported_endpoint(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            transport = RecordingTransport()
            storage = ReputationStorage(Path(folder) / "reputation.db")
            engine = ReputationEngine(config_for("abuseipdb"), secrets(), storage, transport=transport)
            result = engine.query_ip("2606:4700:4700::1111", providers=["abuseipdb"])
            self.assertEqual(len(transport.calls), 1)
            self.assertIn("abuseipdb.com", transport.calls[0])
            self.assertEqual(result["providers"][0]["status"], "ok")
            self.assertEqual(storage.query_count_since("abuseipdb", 0), 1)

    def test_disabled_provider_is_not_queried(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            transport = RecordingTransport()
            engine = ReputationEngine(
                config_for(),
                secrets(),
                ReputationStorage(Path(folder) / "reputation.db"),
                transport=transport,
            )
            result = engine.query_ip("8.8.8.8", providers=["greynoise"])
            self.assertEqual(transport.calls, [])
            self.assertEqual(result["providers"][0]["status"], "disabled")

    def test_provider_eligibility_exposes_capability_and_rate_limit_states(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            storage = ReputationStorage(Path(folder) / "reputation.db")
            engine = ReputationEngine(
                config_for("greynoise", daily_limit=1),
                secrets(),
                storage,
                transport=RecordingTransport(),
            )
            decision = engine.provider_eligibility("greynoise", "8.8.8.8")
            self.assertEqual(decision["eligibility"], "eligible")
            self.assertEqual(decision["state"], "query_required")
            storage.reserve_query("greynoise", "8.8.8.8", int(time.time()), 1)
            limited = engine.provider_eligibility("greynoise", "8.8.4.4")
            self.assertEqual(limited["eligibility"], "eligible")
            self.assertEqual(limited["state"], "rate_limited")
            unsupported = engine.provider_eligibility("greynoise", "2606:4700:4700::1111")
            self.assertEqual(unsupported["eligibility"], "not_applicable")
            self.assertEqual(unsupported["state"], "not_applicable")

    def test_cached_and_forced_refresh_quota_only_apply_to_eligible_provider(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            transport = RecordingTransport()
            storage = ReputationStorage(Path(folder) / "reputation.db")
            engine = ReputationEngine(
                config_for("abuseipdb", "greynoise"), secrets(), storage, transport=transport
            )
            engine.query_ip("8.8.8.8", providers=["abuseipdb"])
            engine.query_ip("8.8.8.8", providers=["abuseipdb"])
            self.assertEqual(len(transport.calls), 1)
            engine.query_ip("8.8.8.8", providers=["abuseipdb"], force=True)
            self.assertEqual(len(transport.calls), 2)
            engine.query_ip("2606:4700:4700::1111", providers=["greynoise"], force=True)
            self.assertEqual(len(transport.calls), 2)
            self.assertEqual(storage.query_count_since("abuseipdb", 0), 2)
            self.assertEqual(storage.query_count_since("greynoise", 0), 0)


class ReputationR13RetentionTests(unittest.TestCase):
    def test_provider_query_history_is_retained_for_at_least_thirty_days(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            storage = ReputationStorage(Path(folder) / "reputation.db")
            storage.initialize()
            now = int(time.time())
            two_days_ago = now - 2 * 86400
            storage.reserve_query("abuseipdb", "8.8.8.8", two_days_ago, 10)
            storage.reserve_query("abuseipdb", "1.1.1.1", now, 10)
            self.assertEqual(storage.query_count_since("abuseipdb", 0), 1)
            self.assertEqual(storage.query_history_count_since("abuseipdb", 0), 2)
            storage.cleanup(
                observation_retention_days=30,
                provider_query_retention_days=30,
                batch_size=100,
                now=now,
            )
            self.assertEqual(storage.query_history_count_since("abuseipdb", 0), 2)

    def test_provider_query_cleanup_removes_rows_older_than_retention(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            storage = ReputationStorage(Path(folder) / "reputation.db")
            storage.initialize()
            now = int(time.time())
            old = now - 31 * 86400
            storage.reserve_query("abuseipdb", "8.8.8.8", old, 10)
            storage.reserve_query("abuseipdb", "1.1.1.1", now, 10)
            result = storage.cleanup(
                observation_retention_days=30,
                provider_query_retention_days=30,
                batch_size=100,
                now=now,
            )
            self.assertEqual(result["provider_queries_deleted"], 1)
            self.assertEqual(storage.query_history_count_since("abuseipdb", 0), 1)


class ReputationR13ObservationTests(unittest.TestCase):
    def test_snapshot_persists_inbound_outbound_and_unknown_context(self) -> None:
        now = int(time.time())
        snapshot = {
            "ts": now,
            "network": {
                "connections": {
                    "public_peers": [
                        {
                            "ip": "8.8.8.8",
                            "direction": "inbound",
                            "connection_samples": [
                                {
                                    "direction": "inbound",
                                    "local_address": "203.0.113.10",
                                    "local_port": 8443,
                                    "remote_port": 53001,
                                    "protocol": "tcp",
                                    "service_name": "Example Service",
                                    "process_name": "example-service",
                                }
                            ],
                        },
                        {
                            "ip": "1.1.1.1",
                            "direction": "outbound",
                            "connection_samples": [
                                {
                                    "direction": "outbound",
                                    "local_address": "203.0.113.10",
                                    "local_port": 41000,
                                    "remote_port": 443,
                                    "protocol": "tcp",
                                    "service_name": "",
                                    "process_name": "python",
                                }
                            ],
                        },
                        {"ip": "9.9.9.9", "direction": "unknown"},
                    ],
                    "recent_public_peers": [],
                }
            },
        }
        observations = observations_from_snapshot(snapshot)
        self.assertEqual({item.direction for item in observations}, {"inbound", "outbound", "unknown"})
        with tempfile.TemporaryDirectory() as folder:
            engine = ReputationEngine(
                config_for(),
                secrets(),
                ReputationStorage(Path(folder) / "reputation.db"),
                transport=RecordingTransport(),
            )
            probe = ReputationProbe(engine)
            self.assertEqual(probe.observe_snapshot(snapshot, now=now), 3)
            probe.close()
            inbound = engine.storage.get_ip("8.8.8.8")
            outbound = engine.storage.get_ip("1.1.1.1")
            unknown = engine.storage.get_ip("9.9.9.9")
            self.assertEqual(inbound["primary_observation"]["local_port"], 8443)
            self.assertEqual(inbound["primary_observation"]["remote_port"], 53001)
            self.assertTrue(inbound["enforcement_eligible"])
            self.assertEqual(outbound["security_relevance"], "outbound_dependency")
            self.assertFalse(outbound["enforcement_eligible"])
            self.assertEqual(unknown["security_relevance"], "unknown_context")
            self.assertFalse(unknown["enforcement_eligible"])

    def test_internal_and_loopback_addresses_are_excluded(self) -> None:
        snapshot = {
            "network": {
                "connections": {
                    "public_peers": [
                        {"ip": "127.0.0.1", "direction": "internal"},
                        {"ip": "10.0.0.12", "direction": "internal"},
                    ],
                    "recent_public_peers": [],
                }
            }
        }
        self.assertEqual(observed_public_ips(snapshot), [])
        self.assertEqual(observations_from_snapshot(snapshot), [])
        with tempfile.TemporaryDirectory() as folder:
            engine = ReputationEngine(
                config_for("greynoise"),
                secrets(),
                ReputationStorage(Path(folder) / "reputation.db"),
                transport=RecordingTransport(),
            )
            with self.assertRaises(ValueError):
                engine.query_ip("127.0.0.1", providers=["greynoise"])
            with self.assertRaises(ValueError):
                engine.query_ip("10.0.0.12", providers=["greynoise"])

    def test_multiple_observations_aggregate_without_losing_ports(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            storage = ReputationStorage(Path(folder) / "reputation.db")
            storage.initialize()
            storage.record_observation(
                ReputationObservation(
                    ip="8.8.8.8",
                    observed_at=1770000000,
                    observation_source="network_snapshot",
                    direction="inbound",
                    local_port=8443,
                    remote_port=53001,
                    snapshot_reference="one",
                )
            )
            storage.record_observation(
                ReputationObservation(
                    ip="8.8.8.8",
                    observed_at=1770000001,
                    observation_source="network_snapshot",
                    direction="inbound",
                    local_port=9443,
                    remote_port=53002,
                    snapshot_reference="two",
                )
            )
            row = storage.get_ip("8.8.8.8")
            self.assertEqual(row["observation_count"], 2)
            self.assertEqual(row["first_observed"], 1770000000)
            self.assertEqual(row["last_observed"], 1770000001)
            self.assertEqual(
                {(item["local_port"], item["remote_port"]) for item in row["recent_observations"]},
                {(8443, 53001), (9443, 53002)},
            )

    def test_manual_lookup_is_persisted_but_informational_only(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            engine = ReputationEngine(
                config_for(),
                secrets(),
                ReputationStorage(Path(folder) / "reputation.db"),
                transport=RecordingTransport(),
            )
            result = engine.query_ip("8.8.8.8", providers=["greynoise"])
            self.assertEqual(result["primary_observation"]["observation_source"], "manual_query")
            self.assertEqual(result["primary_observation"]["direction"], "manual")
            self.assertFalse(result["enforcement_eligible"])
            self.assertIn("informational", result["eligibility_reason"].lower())

    def test_secret_bearing_values_and_query_strings_are_not_persisted(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            storage = ReputationStorage(Path(folder) / "reputation.db")
            storage.initialize()
            storage.record_observation(
                ReputationObservation(
                    ip="8.8.8.8",
                    observed_at=1770000000,
                    observation_source="caddy_request",
                    direction="inbound",
                    local_port=443,
                    request_path_class="/api/users/123456789?token=secret&name=rob",
                    details={
                        "Authorization": "Bearer secret",
                        "Cookie": "session=secret",
                        "api_key": "secret",
                        "url": "https://example.com/path?password=secret",
                        "safe": "retained",
                    },
                    snapshot_reference="safe-reference",
                )
            )
            row = storage.get_ip("8.8.8.8")["primary_observation"]
            rendered = json.dumps(row)
            self.assertNotIn("Bearer secret", rendered)
            self.assertNotIn("session=secret", rendered)
            self.assertNotIn("password=secret", rendered)
            self.assertNotIn("token=secret", rendered)
            self.assertEqual(row["request_path_class"], "/api/users/:id")
            self.assertEqual(row["details"]["url"], "/path")
            self.assertEqual(row["details"]["safe"], "retained")

    def test_protection_event_can_establish_future_eligibility_without_enforcement(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            storage = ReputationStorage(Path(folder) / "reputation.db")
            storage.initialize()
            storage.record_observation(
                ReputationObservation(
                    ip="8.8.8.8",
                    observed_at=1770000000,
                    observation_source="protection_event",
                    direction="unknown",
                    protection_event_present=True,
                )
            )
            row = storage.get_ip("8.8.8.8")
            self.assertTrue(row["enforcement_eligible"])
            self.assertEqual(row["security_relevance"], "inbound_client")
            with closing(sqlite3.connect(storage.path)) as connection:
                tables = {
                    row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
                }
            self.assertNotIn("blocks", tables)

    def test_legacy_r12_rows_migrate_unknown_and_ineligible(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            db = Path(folder) / "reputation.db"
            connection = sqlite3.connect(db)
            connection.executescript("""
                CREATE TABLE reputation_ips (
                    ip TEXT PRIMARY KEY, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
                    first_observed INTEGER NOT NULL DEFAULT 0, last_observed INTEGER NOT NULL DEFAULT 0,
                    observation_count INTEGER NOT NULL DEFAULT 0, last_checked INTEGER NOT NULL DEFAULT 0,
                    score INTEGER, verdict TEXT NOT NULL DEFAULT 'unrated', summary TEXT NOT NULL DEFAULT '',
                    provider_count INTEGER NOT NULL DEFAULT 0, malicious_count INTEGER NOT NULL DEFAULT 0,
                    suspicious_count INTEGER NOT NULL DEFAULT 0, error_count INTEGER NOT NULL DEFAULT 0,
                    details_json TEXT NOT NULL DEFAULT '{}');
                CREATE TABLE reputation_provider_results (
                    ip TEXT NOT NULL, provider TEXT NOT NULL, checked_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
                    status TEXT NOT NULL, verdict TEXT NOT NULL, risk_score INTEGER, summary TEXT NOT NULL,
                    details_json TEXT NOT NULL, error TEXT NOT NULL DEFAULT '', PRIMARY KEY(ip, provider));
                CREATE TABLE reputation_provider_queries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, provider TEXT NOT NULL, ip TEXT NOT NULL, queried_at INTEGER NOT NULL);
                INSERT INTO reputation_ips(ip, first_seen, last_seen, first_observed, last_observed, observation_count)
                VALUES ('8.8.8.8', 1760000000, 1760000100, 1760000000, 1760000100, 4);
                INSERT INTO reputation_provider_results(
                    ip, provider, checked_at, expires_at, status, verdict, risk_score, summary, details_json, error
                ) VALUES ('8.8.8.8', 'greynoise', 1760000000, 1760003600, 'ok', 'informational', 0, 'legacy', '{}', '');
                INSERT INTO reputation_provider_queries(provider, ip, queried_at)
                VALUES ('greynoise', '8.8.8.8', 1760000000);
            """)
            connection.commit()
            connection.close()
            storage = ReputationStorage(db)
            storage.initialize()
            row = storage.get_ip("8.8.8.8")
            self.assertEqual(row["primary_observation"]["observation_source"], "legacy_r12")
            self.assertEqual(row["primary_observation"]["direction"], "unknown")
            self.assertEqual(row["security_relevance"], "unknown_context")
            self.assertFalse(row["enforcement_eligible"])
            self.assertEqual(row["eligibility_reason"], "Legacy R12 record without observation provenance")
            with closing(sqlite3.connect(db)) as migrated:
                self.assertEqual(
                    migrated.execute(
                        "SELECT address_family FROM reputation_provider_results WHERE ip='8.8.8.8'"
                    ).fetchone()[0],
                    "ipv4",
                )
                self.assertEqual(
                    migrated.execute(
                        "SELECT address_family FROM reputation_provider_queries WHERE ip='8.8.8.8'"
                    ).fetchone()[0],
                    "ipv4",
                )


class ReputationR13ScoringTests(unittest.TestCase):
    def _engine(self, folder: str) -> ReputationEngine:
        return ReputationEngine(
            config_for(),
            secrets(),
            ReputationStorage(Path(folder) / "reputation.db"),
            transport=RecordingTransport(),
        )

    @staticmethod
    def result(
        provider: str,
        *,
        verdict: str,
        risk: int | None,
        status: str = "ok",
        malicious: bool = False,
        suspicious: bool = False,
        hosting: bool = False,
    ) -> ProviderResult:
        return ProviderResult(
            "8.8.8.8",
            provider,
            1770000000,
            1770001000,
            status,
            verdict,
            risk,
            "test",
            {},
            malicious_signal=malicious,
            suspicious_signal=suspicious,
            is_hosting=hosting,
        )

    def test_single_malicious_provider_is_not_called_corroborated(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            aggregate = self._engine(folder)._aggregate(
                "8.8.8.8",
                {
                    "abuseipdb": self.result("abuseipdb", verdict="malicious", risk=100, malicious=True),
                    "greynoise": self.result("greynoise", verdict="unknown", risk=None, status="not_found"),
                },
            )
            self.assertEqual(aggregate["evidence_level"], "single_provider_high_risk")
            self.assertNotIn("corroborated", aggregate["summary"].lower())

    def test_two_malicious_providers_produce_strong_corroboration(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            aggregate = self._engine(folder)._aggregate(
                "8.8.8.8",
                {
                    "abuseipdb": self.result("abuseipdb", verdict="malicious", risk=100, malicious=True),
                    "greynoise": self.result("greynoise", verdict="malicious", risk=90, malicious=True),
                },
            )
            self.assertEqual(aggregate["evidence_level"], "strong_corroboration")
            self.assertEqual(
                aggregate["summary"], "Strong corroborated reputation evidence indicates malicious activity."
            )

    def test_malicious_plus_suspicious_can_produce_strong_concern(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            aggregate = self._engine(folder)._aggregate(
                "8.8.8.8",
                {
                    "abuseipdb": self.result("abuseipdb", verdict="malicious", risk=100, malicious=True),
                    "greynoise": self.result("greynoise", verdict="suspicious", risk=80, suspicious=True),
                },
            )
            self.assertEqual(aggregate["evidence_level"], "strong_corroboration")

    def test_hosting_alone_does_not_create_material_concern(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            aggregate = self._engine(folder)._aggregate(
                "8.8.8.8",
                {
                    "virustotal": self.result("virustotal", verdict="clean", risk=0, hosting=True),
                },
            )
            self.assertEqual(aggregate["verdict"], "good")
            self.assertEqual(aggregate["reputation_score"], 100)

    def test_error_and_not_applicable_do_not_reduce_score(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            aggregate = self._engine(folder)._aggregate(
                "8.8.8.8",
                {
                    "abuseipdb": self.result("abuseipdb", verdict="clean", risk=0),
                    "greynoise": self.result(
                        "greynoise", verdict="unknown", risk=None, status="not_applicable"
                    ),
                    "virustotal": self.result("virustotal", verdict="unknown", risk=None, status="error"),
                },
            )
            self.assertEqual(aggregate["reputation_score"], 100)
            self.assertEqual(aggregate["reputation_risk"], 0)
            self.assertEqual(aggregate["error_count"], 1)

    def test_risk_is_always_inverse_of_score(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            aggregate = self._engine(folder)._aggregate(
                "8.8.8.8",
                {
                    "abuseipdb": self.result("abuseipdb", verdict="suspicious", risk=43, suspicious=True),
                },
            )
            self.assertEqual(aggregate["reputation_risk"], 100 - aggregate["reputation_score"])
            self.assertEqual(aggregate["score_direction"], "100_is_best")


class ReputationR13DiagnosticsAndRetentionTests(unittest.TestCase):
    def test_diagnostics_report_direction_status_cache_and_eligibility(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            storage = ReputationStorage(Path(folder) / "reputation.db")
            engine = ReputationEngine(
                config_for("greynoise"), secrets(), storage, transport=RecordingTransport()
            )
            storage.record_observation(
                ReputationObservation(
                    ip="8.8.8.8",
                    observed_at=int(time.time()),
                    observation_source="network_snapshot",
                    direction="inbound",
                    local_port=443,
                )
            )
            storage.record_observation(
                ReputationObservation(
                    ip="1.1.1.1",
                    observed_at=int(time.time()),
                    observation_source="network_snapshot",
                    direction="outbound",
                    remote_port=443,
                )
            )
            engine.query_ip("2606:4700:4700::1111", providers=["greynoise"])
            diagnostics = engine.status()["diagnostics"]
            self.assertEqual(diagnostics["inbound_ips"], 1)
            self.assertEqual(diagnostics["outbound_ips"], 1)
            self.assertEqual(diagnostics["not_applicable_provider_checks"], 1)
            self.assertGreaterEqual(diagnostics["informational_only_ips"], 2)
            self.assertGreater(diagnostics["database_size_bytes"], 0)

    def test_bounded_cleanup_removes_old_detail_but_preserves_aggregate(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            storage = ReputationStorage(Path(folder) / "reputation.db")
            storage.initialize()
            old = int(time.time()) - 40 * 86400
            storage.record_observation(
                ReputationObservation(
                    ip="8.8.8.8",
                    observed_at=old,
                    observation_source="network_snapshot",
                    direction="inbound",
                    local_port=443,
                    snapshot_reference="old",
                )
            )
            before = storage.get_ip("8.8.8.8")
            cleaned = storage.cleanup(
                observation_retention_days=30,
                provider_query_retention_days=30,
                batch_size=100,
                now=int(time.time()),
            )
            after = storage.get_ip("8.8.8.8")
            self.assertEqual(cleaned["observations_deleted"], 1)
            self.assertEqual(after["observation_count"], before["observation_count"])
            self.assertEqual(after["first_observed"], before["first_observed"])
            self.assertEqual(after["recent_observations"], [])

    def test_reputation_module_has_no_protection_enforcement_import(self) -> None:
        source = (Path(__file__).parents[1] / "edgewatch" / "reputation.py").read_text(encoding="utf-8")
        self.assertNotIn("ProtectionStorage", source)
        self.assertNotIn(".block(", source)
        self.assertNotIn("firewall", source.lower())


if __name__ == "__main__":
    unittest.main()

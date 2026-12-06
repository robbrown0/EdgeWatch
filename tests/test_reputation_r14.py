from __future__ import annotations

import json
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from edgewatch.config import ReputationConfig, ReputationProviderConfig, ReputationSecrets
from edgewatch.reputation import (
    ProviderResult,
    ReputationEngine,
    ReputationObservation,
    ReputationStorage,
    calculate_aggregate,
    normalize_provider_result,
    observations_from_snapshot,
)


def provider(enabled: bool = True, limit: int = 100) -> ReputationProviderConfig:
    return ReputationProviderConfig(enabled=enabled, daily_query_limit=limit)


def config(*enabled: str) -> ReputationConfig:
    active = set(enabled)
    return ReputationConfig(
        enabled=True,
        cache_seconds=3600,
        error_cache_seconds=120,
        lookup_timeout_seconds=1,
        worker_interval_seconds=0,
        queue_limit=100,
        observation_retention_days=30,
        provider_query_retention_days=30,
        cleanup_interval_seconds=300,
        cleanup_batch_size=100,
        abuseipdb=provider("abuseipdb" in active),
        greynoise=provider("greynoise" in active),
        spamhaus=provider("spamhaus" in active),
        virustotal=provider("virustotal" in active),
    )


def secrets() -> ReputationSecrets:
    return ReputationSecrets("abuse-secret", "grey-secret", "spam-secret", "vt-secret")


class RecordingTransport:
    def __init__(self):
        self.calls: list[str] = []

    def __call__(self, url: str, headers: dict[str, str], timeout: float):
        self.calls.append(url)
        if "abuseipdb" in url:
            return 200, {"data": {"abuseConfidenceScore": 100, "totalReports": 65,
                                   "numDistinctUsers": 42, "countryCode": "RU",
                                   "usageType": "Data Center/Web Hosting/Transit",
                                   "isTor": False, "isWhitelisted": False}}
        if "greynoise" in url:
            return 200, {"noise": True, "riot": False, "classification": "malicious",
                         "name": "scanner", "last_seen": "2026-07-15"}
        raise AssertionError(url)


class NormalizationTests(unittest.TestCase):
    def test_abuseipdb_normalizes_provider_neutral_evidence(self):
        result = normalize_provider_result(
            ip="45.148.10.60", provider="abuseipdb", checked_at=10, expires_at=20,
            status="ok", details={"data": {"abuseConfidenceScore": 100,
                "totalReports": 65, "numDistinctUsers": 42, "countryCode": "ru",
                "usageType": "Data Center/Web Hosting/Transit", "isTor": True,
                "isWhitelisted": False, "isp": "Example ISP", "domain": "example.test"}},
        )
        self.assertEqual(result.verdict, "malicious")
        self.assertEqual(result.risk_score, 100)
        self.assertTrue(result.malicious_signal)
        self.assertFalse(result.suspicious_signal)
        self.assertEqual(result.report_count, 65)
        self.assertEqual(result.distinct_reporter_count, 42)
        self.assertEqual(result.country_code, "RU")
        self.assertEqual(result.classification, "Data Center/Web Hosting/Transit")
        self.assertTrue(result.is_tor)
        self.assertTrue(result.is_hosting)
        self.assertIsNone(result.confidence)

    def test_abuseipdb_thresholds_and_clean(self):
        suspicious = normalize_provider_result(
            ip="8.8.8.8", provider="abuseipdb", checked_at=1, expires_at=2,
            status="ok", details={"data": {"abuseConfidenceScore": 60, "totalReports": 2}},
        )
        clean = normalize_provider_result(
            ip="1.1.1.1", provider="abuseipdb", checked_at=1, expires_at=2,
            status="ok", details={"data": {"abuseConfidenceScore": 0, "totalReports": 0}},
        )
        self.assertEqual((suspicious.verdict, suspicious.suspicious_signal), ("suspicious", True))
        self.assertEqual((clean.verdict, clean.risk_score), ("clean", 0))
        self.assertFalse(clean.malicious_signal)

    def test_greynoise_malicious_benign_riot_and_unknown_noise(self):
        malicious = normalize_provider_result(
            ip="8.8.8.8", provider="greynoise", checked_at=1, expires_at=2,
            status="ok", details={"noise": True, "riot": False, "classification": "malicious"},
        )
        riot = normalize_provider_result(
            ip="1.1.1.1", provider="greynoise", checked_at=1, expires_at=2,
            status="ok", details={"noise": True, "riot": True, "classification": "benign", "name": "Cloudflare"},
        )
        unknown = normalize_provider_result(
            ip="9.9.9.9", provider="greynoise", checked_at=1, expires_at=2,
            status="ok", details={"noise": True, "riot": False, "classification": "unknown"},
        )
        self.assertEqual((malicious.verdict, malicious.risk_score, malicious.malicious_signal), ("malicious", 95, True))
        self.assertEqual((riot.verdict, riot.risk_score), ("informational", 0))
        self.assertTrue(riot.informational_signal)
        self.assertTrue(riot.is_known_service)
        self.assertEqual((unknown.verdict, unknown.risk_score), ("suspicious", 55))

    def test_not_found_and_not_applicable_are_unknown_not_clean(self):
        for status in ("not_found", "not_applicable"):
            result = normalize_provider_result(
                ip="8.8.8.8", provider="greynoise", checked_at=1, expires_at=2,
                status=status, details={},
            )
            self.assertEqual(result.verdict, "unknown")
            self.assertIsNone(result.risk_score)
            self.assertFalse(result.malicious_signal)
            self.assertFalse(result.suspicious_signal)


class AggregateTests(unittest.TestCase):
    @staticmethod
    def result(provider_name: str, risk: int | None, verdict: str, *, status: str = "ok") -> ProviderResult:
        return ProviderResult("8.8.8.8", provider_name, 1, 2, status, verdict, risk,
                              verdict, {}, malicious_signal=verdict == "malicious",
                              suspicious_signal=verdict == "suspicious")

    def test_score_and_risk_are_inverse_and_clamped(self):
        aggregate = calculate_aggregate("8.8.8.8", {
            "abuseipdb": self.result("abuseipdb", 100, "malicious"),
            "greynoise": self.result("greynoise", 95, "malicious"),
        })
        self.assertEqual(aggregate["reputation_score"], 0)
        self.assertEqual(aggregate["reputation_risk"], 100)
        self.assertEqual(aggregate["verdict"], "malicious")

    def test_error_not_found_and_not_applicable_do_not_improve_score(self):
        aggregate = calculate_aggregate("8.8.8.8", {
            "greynoise": self.result("greynoise", None, "unknown", status="not_found"),
            "abuseipdb": self.result("abuseipdb", None, "unknown", status="error"),
        })
        self.assertIsNone(aggregate["reputation_score"])
        self.assertIsNone(aggregate["reputation_risk"])
        self.assertEqual(aggregate["provider_count"], 0)

    def test_provider_disagreement_is_visible(self):
        aggregate = calculate_aggregate("8.8.8.8", {
            "abuseipdb": self.result("abuseipdb", 100, "malicious"),
            "greynoise": self.result("greynoise", 0, "informational"),
        })
        self.assertTrue(aggregate["provider_disagreements"])
        self.assertIn("disagreement", aggregate["summary"].lower())


class EngineAndMigrationTests(unittest.TestCase):
    def test_greynoise_ipv6_skips_http_quota_and_query_ledger(self):
        with tempfile.TemporaryDirectory() as folder:
            transport = RecordingTransport()
            storage = ReputationStorage(Path(folder) / "reputation.db")
            engine = ReputationEngine(config("greynoise"), secrets(), storage, transport=transport)
            result = engine.query_ip("2606:4700:4700::1111", providers=["greynoise"], force=True)
            self.assertEqual(transport.calls, [])
            self.assertEqual(result["providers"][0]["status"], "not_applicable")
            with sqlite3.connect(storage.path) as connection:
                self.assertEqual(connection.execute("SELECT COUNT(*) FROM reputation_provider_queries").fetchone()[0], 0)
                self.assertEqual(connection.execute("SELECT COUNT(*) FROM reputation_lookup_events").fetchone()[0], 0)
                row = connection.execute("SELECT address_family, status, error FROM reputation_provider_results").fetchone()
            self.assertEqual(row, ("ipv6", "not_applicable", ""))

    def test_known_malicious_refresh_persists_normalized_columns_and_inverse_risk(self):
        with tempfile.TemporaryDirectory() as folder:
            storage = ReputationStorage(Path(folder) / "reputation.db")
            engine = ReputationEngine(config("abuseipdb", "greynoise"), secrets(), storage, transport=RecordingTransport())
            result = engine.query_ip("45.148.10.60", providers=["abuseipdb", "greynoise"], force=True)
            self.assertEqual((result["score"], result["reputation_risk"], result["verdict"]), (0, 100, "malicious"))
            with sqlite3.connect(storage.path) as connection:
                connection.row_factory = sqlite3.Row
                rows = connection.execute("SELECT * FROM reputation_provider_results ORDER BY provider").fetchall()
            self.assertTrue(all(row["malicious_signal"] == 1 for row in rows))
            abuse = next(row for row in rows if row["provider"] == "abuseipdb")
            self.assertEqual((abuse["report_count"], abuse["distinct_reporter_count"], abuse["country_code"]), (65, 42, "RU"))

    def test_backfill_is_local_only_and_runs_once(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "reputation.db"
            storage = ReputationStorage(path)
            storage.initialize()
            now = int(time.time())
            with sqlite3.connect(path) as connection:
                connection.execute("DELETE FROM reputation_metadata WHERE key IN ('schema_version','normalization_version')")
                connection.execute("INSERT OR REPLACE INTO reputation_ips(ip,address_family,first_seen,last_seen,first_observed,last_observed,observation_count,last_checked,score,reputation_risk,verdict,summary,provider_count,malicious_count,suspicious_count,error_count,security_relevance,enforcement_eligible,eligibility_reason,details_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    ("45.148.10.60", "ipv4", now, now, now, now, 1, now, 0, None, "malicious", "legacy", 1, 1, 0, 0, "unknown_context", 0, "legacy", "{}"))
                connection.execute("INSERT OR REPLACE INTO reputation_provider_results(ip,provider,checked_at,expires_at,status,verdict,risk_score,confidence,malicious_signal,suspicious_signal,informational_signal,report_count,distinct_reporter_count,classification,is_tor,is_vpn,is_hosting,is_cdn,is_known_service,country_code,address_family,summary,details_json,error) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    ("45.148.10.60", "abuseipdb", now, now+3600, "ok", "malicious", 100, None, None, None, None, None, None, None, None, None, None, None, None, None, "ipv4", "legacy", json.dumps({"data":{"abuseConfidenceScore":100,"totalReports":65,"numDistinctUsers":42,"countryCode":"RU","usageType":"Data Center/Web Hosting/Transit"}}), ""))
                connection.commit()
            with patch.object(ReputationStorage, "_backfill_provider_results", wraps=storage._backfill_provider_results) as backfill:
                storage.initialize()
                storage.initialize()
                self.assertEqual(backfill.call_count, 1)
            with sqlite3.connect(path) as connection:
                row = connection.execute("SELECT malicious_signal,report_count,distinct_reporter_count,country_code FROM reputation_provider_results").fetchone()
                aggregate = connection.execute("SELECT score,reputation_risk FROM reputation_ips WHERE ip='45.148.10.60'").fetchone()
            self.assertEqual(row, (1, 65, 42, "RU"))
            self.assertEqual(aggregate, (20, 80))

    def test_exact_r12_minimal_schema_migrates_locally_as_unknown_context(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "reputation.db"
            now = int(time.time())
            with sqlite3.connect(path) as connection:
                connection.executescript("""
                    PRAGMA foreign_keys=ON;
                    CREATE TABLE reputation_ips (
                        ip TEXT PRIMARY KEY, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
                        last_checked INTEGER NOT NULL DEFAULT 0, score INTEGER,
                        verdict TEXT NOT NULL DEFAULT 'unrated', summary TEXT NOT NULL DEFAULT '',
                        provider_count INTEGER NOT NULL DEFAULT 0, malicious_count INTEGER NOT NULL DEFAULT 0,
                        suspicious_count INTEGER NOT NULL DEFAULT 0, error_count INTEGER NOT NULL DEFAULT 0,
                        details_json TEXT NOT NULL DEFAULT '{}'
                    );
                    CREATE TABLE reputation_provider_results (
                        ip TEXT NOT NULL, provider TEXT NOT NULL, checked_at INTEGER NOT NULL,
                        expires_at INTEGER NOT NULL, status TEXT NOT NULL, verdict TEXT NOT NULL,
                        risk_score INTEGER, summary TEXT NOT NULL, details_json TEXT NOT NULL,
                        error TEXT NOT NULL DEFAULT '', PRIMARY KEY(ip, provider),
                        FOREIGN KEY(ip) REFERENCES reputation_ips(ip) ON DELETE CASCADE
                    );
                """)
                connection.execute(
                    "INSERT INTO reputation_ips VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    ("45.148.10.60", now-900, now-100, now-100, 0, "malicious",
                     "legacy R12 aggregate", 1, 1, 0, 0, "{}"),
                )
                connection.execute(
                    "INSERT INTO reputation_provider_results VALUES (?,?,?,?,?,?,?,?,?,?)",
                    ("45.148.10.60", "abuseipdb", now-100, now+3600, "ok", "malicious", 100,
                     "100% abuse confidence across 65 recent reports",
                     json.dumps({"data": {"abuseConfidenceScore": 100, "totalReports": 65,
                         "numDistinctUsers": 42, "countryCode": "RU"}}), ""),
                )
                connection.commit()
            storage = ReputationStorage(path)
            with patch("edgewatch.reputation_r14.legacy._http_json", side_effect=AssertionError("external call")):
                storage.initialize()
            with sqlite3.connect(path) as connection:
                connection.row_factory = sqlite3.Row
                aggregate = connection.execute(
                    "SELECT first_seen,last_seen,first_observed,last_observed,observation_count,score,reputation_risk,security_relevance,enforcement_eligible FROM reputation_ips WHERE ip='45.148.10.60'"
                ).fetchone()
                provider_row = connection.execute(
                    "SELECT malicious_signal,report_count,distinct_reporter_count,country_code FROM reputation_provider_results WHERE provider='abuseipdb'"
                ).fetchone()
                external_ledgers = connection.execute("SELECT COUNT(*) FROM reputation_provider_queries").fetchone()[0]
            self.assertEqual(tuple(provider_row), (1, 65, 42, "RU"))
            self.assertEqual(tuple(aggregate), (now-900, now-100, 0, 0, 0, 20, 80, "unknown_context", 0))
            self.assertEqual(external_ledgers, 0)

    def test_exact_r13_provider_table_is_rebuilt_normalized_and_history_preserved(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "reputation.db"
            now = int(time.time())
            with sqlite3.connect(path) as connection:
                connection.executescript("""
                    PRAGMA foreign_keys=ON;
                    CREATE TABLE reputation_ips (
                        ip TEXT PRIMARY KEY, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
                        first_observed INTEGER NOT NULL DEFAULT 0, last_observed INTEGER NOT NULL DEFAULT 0,
                        observation_count INTEGER NOT NULL DEFAULT 0, last_checked INTEGER NOT NULL DEFAULT 0,
                        score INTEGER, reputation_risk INTEGER, verdict TEXT NOT NULL DEFAULT 'unrated',
                        summary TEXT NOT NULL DEFAULT '', provider_count INTEGER NOT NULL DEFAULT 0,
                        malicious_count INTEGER NOT NULL DEFAULT 0, suspicious_count INTEGER NOT NULL DEFAULT 0,
                        error_count INTEGER NOT NULL DEFAULT 0, address_family TEXT NOT NULL DEFAULT '',
                        security_relevance TEXT NOT NULL DEFAULT 'unknown_context',
                        enforcement_eligible INTEGER NOT NULL DEFAULT 0,
                        eligibility_reason TEXT NOT NULL DEFAULT 'Legacy R12 record without observation provenance',
                        details_json TEXT NOT NULL DEFAULT '{}'
                    );
                    CREATE TABLE reputation_provider_results (
                        ip TEXT NOT NULL, provider TEXT NOT NULL, checked_at INTEGER NOT NULL,
                        expires_at INTEGER NOT NULL, status TEXT NOT NULL, verdict TEXT NOT NULL,
                        risk_score INTEGER, confidence INTEGER,
                        malicious_signal INTEGER NOT NULL DEFAULT 0,
                        suspicious_signal INTEGER NOT NULL DEFAULT 0,
                        informational_signal INTEGER NOT NULL DEFAULT 0,
                        report_count INTEGER, distinct_reporter_count INTEGER,
                        classification TEXT NOT NULL DEFAULT '', is_tor INTEGER NOT NULL DEFAULT 0,
                        is_vpn INTEGER NOT NULL DEFAULT 0, is_hosting INTEGER NOT NULL DEFAULT 0,
                        is_cdn INTEGER NOT NULL DEFAULT 0, is_known_service INTEGER NOT NULL DEFAULT 0,
                        country_code TEXT NOT NULL DEFAULT '', address_family TEXT NOT NULL DEFAULT '',
                        summary TEXT NOT NULL, details_json TEXT NOT NULL, error TEXT NOT NULL DEFAULT '',
                        PRIMARY KEY(ip, provider),
                        FOREIGN KEY(ip) REFERENCES reputation_ips(ip) ON DELETE CASCADE
                    );
                """)
                connection.execute(
                    "INSERT INTO reputation_ips VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    ("45.148.10.60", now-500, now-10, now-500, now-10, 7, now-10,
                     0, None, "malicious", "legacy aggregate", 2, 2, 0, 0, "ipv4",
                     "inbound_service_client", 1, "Inbound client reached a configured service", "{}"),
                )
                connection.execute(
                    "INSERT INTO reputation_provider_results VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    ("45.148.10.60", "abuseipdb", now-10, now+3600, "ok", "malicious", 100,
                     None, 0, 0, 0, None, None, "", 0, 0, 0, 0, 0, "", "ipv4",
                     "100% abuse confidence across 65 recent reports",
                     json.dumps({"data": {"abuseConfidenceScore": 100, "totalReports": 65,
                         "numDistinctUsers": 42, "countryCode": "RU",
                         "usageType": "Data Center/Web Hosting/Transit", "isTor": False}}), ""),
                )
                connection.execute(
                    "INSERT INTO reputation_provider_results VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    ("45.148.10.60", "greynoise", now-10, now+3600, "ok", "malicious", 95,
                     None, 0, 0, 0, None, None, "", 0, 0, 0, 0, 0, "", "ipv4",
                     "GreyNoise classification: malicious",
                     json.dumps({"noise": True, "riot": False, "classification": "malicious"}), ""),
                )
                connection.commit()
            storage = ReputationStorage(path)
            with patch("edgewatch.reputation_r14.legacy._http_json", side_effect=AssertionError("external call")):
                storage.initialize()
            with sqlite3.connect(path) as connection:
                connection.row_factory = sqlite3.Row
                columns = {row["name"]: row for row in connection.execute("PRAGMA table_info(reputation_provider_results)")}
                abuse = connection.execute(
                    "SELECT malicious_signal,report_count,distinct_reporter_count,country_code,is_hosting FROM reputation_provider_results WHERE provider='abuseipdb'"
                ).fetchone()
                aggregate = connection.execute(
                    "SELECT first_seen,last_seen,first_observed,last_observed,observation_count,score,reputation_risk,verdict,enforcement_eligible FROM reputation_ips WHERE ip='45.148.10.60'"
                ).fetchone()
            self.assertEqual(columns["malicious_signal"]["notnull"], 0)
            self.assertEqual(tuple(abuse), (1, 65, 42, "RU", 1))
            self.assertEqual(tuple(aggregate), (now-500, now-10, now-500, now-10, 7, 0, 100, "malicious", 1))

    def test_malformed_details_preserves_unknown_without_invention(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "reputation.db"
            storage = ReputationStorage(path)
            storage.initialize()
            now = int(time.time())
            with sqlite3.connect(path) as connection:
                connection.execute("INSERT OR IGNORE INTO reputation_ips(ip,address_family,first_seen,last_seen,first_observed,last_observed,observation_count,last_checked,verdict,summary,security_relevance,enforcement_eligible,eligibility_reason,details_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    ("8.8.8.8","ipv4",now,now,now,now,1,now,"unrated","", "unknown_context",0,"","{}"))
                connection.execute("INSERT OR REPLACE INTO reputation_provider_results(ip,provider,checked_at,expires_at,status,verdict,risk_score,address_family,summary,details_json,error) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    ("8.8.8.8","abuseipdb",now,now+10,"ok","unknown",None,"ipv4","","{bad-json", ""))
                connection.execute("DELETE FROM reputation_metadata WHERE key='normalization_version'")
                connection.commit()
            storage.initialize()
            with sqlite3.connect(path) as connection:
                row = connection.execute("SELECT risk_score,report_count,country_code FROM reputation_provider_results WHERE ip='8.8.8.8'").fetchone()
            self.assertEqual(row, (None, None, None))


class ObservationAndActivityTests(unittest.TestCase):
    def test_caddy_https_never_borrows_peer_ssh_port(self):
        snapshot = {
            "network": {"connections": {"public_peers": [{
                "ip": "8.8.8.8", "direction": "inbound",
                "connection_samples": [{"direction": "inbound", "local_port": 22, "remote_port": 50000, "protocol": "tcp"}],
                "activity": {"kind": "edgewatch", "scheme": "https", "tls": True,
                    "host": "edge.example.invalid", "method": "GET",
                    "path": "/api/v1/history?token=secret", "status": 200,
                    "service_id": "edgewatch", "label": "EdgeWatch dashboard"}
            }], "recent_public_peers": []}}
        }
        rows = observations_from_snapshot(snapshot, now=100)
        caddy = next(row for row in rows if row.observation_source == "caddy_request")
        self.assertEqual((caddy.local_port, caddy.service_id, caddy.service_name, caddy.direction),
                         (443, "edgewatch", "EdgeWatch dashboard", "inbound"))
        self.assertNotIn("secret", caddy.request_path_class)

    def test_grouping_cursor_filters_and_detail_timeline(self):
        with tempfile.TemporaryDirectory() as folder:
            storage = ReputationStorage(Path(folder) / "reputation.db")
            storage.initialize()
            now = int(time.time())
            for offset in (0, 1, 2):
                storage.record_observation(ReputationObservation(
                    ip="8.8.8.8", observed_at=now, observation_source="caddy_request",
                    direction="inbound", service_id="edgewatch", service_name="EdgeWatch dashboard",
                    hostname="edge.example.invalid", local_port=443, request_method="GET",
                    request_path_class="/api/v1/history", snapshot_reference=f"caddy:{offset}"))
            page = storage.activity_groups(limit=10, filters={"direction": ["inbound"]})
            self.assertEqual(len(page["items"]), 1)
            self.assertEqual(page["items"][0]["observation_count"], 3)
            cursor = page["next_cursor"]
            storage.record_observation(ReputationObservation(
                ip="1.1.1.1", observed_at=now+5, observation_source="manual_query",
                direction="manual", snapshot_reference="manual:1"))
            incremental = storage.activity_groups(after_id=cursor, limit=10)
            self.assertEqual([item["ip"] for item in incremental["items"]], ["1.1.1.1"])
            detail = storage.ip_details("8.8.8.8")
            self.assertEqual(detail["enforcement_metadata"]["enforcement_enabled"], False)
            timeline = storage.ip_timeline("8.8.8.8")
            self.assertEqual(timeline["items"][-1]["outcome"], "observe_only")

    def test_incremental_cursor_does_not_skip_large_activity_bursts(self):
        with tempfile.TemporaryDirectory() as folder:
            storage = ReputationStorage(Path(folder) / "reputation.db")
            storage.initialize()
            now = int(time.time())
            storage.record_observation(ReputationObservation(
                ip="8.8.8.8", observed_at=now, observation_source="manual_query",
                direction="manual", snapshot_reference="cursor:seed"))
            seed = storage.activity_groups(limit=10)["next_cursor"]
            addresses = ["1.1.1.1", "9.9.9.9", "208.67.222.222", "4.2.2.1", "45.148.10.60"]
            for index, address in enumerate(addresses):
                storage.record_observation(ReputationObservation(
                    ip=address, observed_at=now + index + 1,
                    observation_source="manual_query", direction="manual",
                    snapshot_reference=f"cursor:{index}"))
            first = storage.activity_groups(after_id=seed, limit=2)
            second = storage.activity_groups(after_id=first["next_cursor"], limit=2)
            third = storage.activity_groups(after_id=second["next_cursor"], limit=2)
            seen = [item["ip"] for page in (first, second, third) for item in page["items"]]
            self.assertEqual(seen, addresses)
            self.assertTrue(first["has_more"])
            self.assertTrue(second["has_more"])
            self.assertFalse(third["has_more"])

    def test_live_activity_omits_details_and_stays_below_helper_ceiling(self):
        with tempfile.TemporaryDirectory() as folder:
            storage = ReputationStorage(Path(folder) / "reputation.db")
            storage.initialize()
            now = int(time.time())
            oversized = {"provider_payload": "x" * 20000, "nested": {"value": "y" * 20000}}
            for index in range(75):
                storage.record_observation(ReputationObservation(
                    ip=f"8.8.{index // 250}.{(index % 250) + 1}",
                    observed_at=now + index,
                    observation_source="caddy_request",
                    direction="inbound",
                    service_id="edgewatch",
                    service_name="EdgeWatch dashboard",
                    hostname="example.invalid",
                    local_port=443,
                    request_method="GET",
                    request_path_class="/bounded",
                    snapshot_reference=f"bounded:{index}",
                    details=oversized,
                ))
            page = storage.activity_groups(limit=200)
            self.assertEqual(len(page["items"]), 50)
            self.assertTrue(page["has_more"])
            for item in page["items"]:
                for event in item["recent_events"]:
                    self.assertNotIn("details", event)
            encoded = json.dumps({"ok": True, **page}, separators=(",", ":")).encode("utf-8") + b"\n"
            self.assertLessEqual(len(encoded), 196_608)

    def test_incremental_poll_query_uses_integer_primary_key_cursor(self):
        with tempfile.TemporaryDirectory() as folder:
            storage = ReputationStorage(Path(folder) / "reputation.db")
            storage.initialize()
            with sqlite3.connect(storage.path) as connection:
                plan = connection.execute(
                    "EXPLAIN QUERY PLAN SELECT o.id FROM reputation_observations o "
                    "JOIN reputation_ips ri ON ri.ip = o.ip "
                    "WHERE o.id > ? ORDER BY o.id ASC LIMIT ?",
                    (10, 100),
                ).fetchall()
            rendered = " ".join(str(row[3]) for row in plan)
            self.assertIn("INTEGER PRIMARY KEY", rendered.upper())
            self.assertNotIn("USE TEMP B-TREE", rendered.upper())

    def test_provider_health_and_details_never_expose_credentials(self):
        with tempfile.TemporaryDirectory() as folder:
            engine = ReputationEngine(config("abuseipdb"), secrets(), ReputationStorage(Path(folder) / "reputation.db"), transport=RecordingTransport())
            engine.query_ip("8.8.8.8", providers=["abuseipdb"])
            rendered = json.dumps(engine.provider_health())
            self.assertNotIn("abuse-secret", rendered)
            self.assertNotIn("grey-secret", rendered)
            self.assertIn("credential_configured", rendered)


if __name__ == "__main__":
    unittest.main()

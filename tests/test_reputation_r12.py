from __future__ import annotations

import copy
import tempfile
import time
import unittest
from pathlib import Path

from edgewatch.config import (
    ReputationConfig,
    ReputationProviderConfig,
    ReputationSecrets,
    load_config,
    load_secrets,
)
from edgewatch.reputation import (
    ReputationEngine,
    ReputationProbe,
    ReputationStorage,
    normalize_public_ip,
    observed_public_ips,
)


class FakeTransport:
    def __init__(self, *, abuse_score: int = 13, malicious: bool = False):
        self.abuse_score = abuse_score
        self.malicious = malicious
        self.calls: list[tuple[str, dict[str, str], float]] = []

    def __call__(
        self,
        url: str,
        headers: dict[str, str],
        timeout: float,
    ) -> tuple[int, dict[str, object]]:
        self.calls.append((url, dict(headers), timeout))
        if "abuseipdb.com" in url:
            return 200, {
                "data": {
                    "abuseConfidenceScore": 100 if self.malicious else self.abuse_score,
                    "totalReports": 34,
                    "numDistinctUsers": 12,
                    "lastReportedAt": "2026-07-14T12:00:00+00:00",
                    "isTor": False,
                    "usageType": "Data Center/Web Hosting/Transit",
                    "isp": "Example Cloud",
                    "countryCode": "US",
                }
            }
        if "greynoise.io" in url:
            if not self.malicious:
                return 404, {"message": "IP not observed"}
            return 200, {
                "ip": "8.8.8.8",
                "noise": True,
                "riot": False,
                "classification": "malicious",
                "name": "Malicious Scanner",
                "last_seen": "2026-07-15",
            }
        if "spamhaus.net" in url:
            if self.malicious:
                return 200, {"resp": [1004]}
            return 404, {"detail": "not listed"}
        if "virustotal.com" in url:
            return 200, {
                "data": {
                    "type": "ip_address",
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": 5 if self.malicious else 0,
                            "suspicious": 0,
                            "harmless": 20,
                            "undetected": 60,
                        },
                        "reputation": -10 if self.malicious else 0,
                        "country": "US",
                        "as_owner": "Example Cloud",
                        "asn": 64500,
                    },
                }
            }
        raise AssertionError(f"Unexpected URL: {url}")


def reputation_config(*, enabled: bool = False, daily_limit: int = 100) -> ReputationConfig:
    return ReputationConfig(
        enabled=enabled,
        cache_seconds=86400,
        error_cache_seconds=300,
        lookup_timeout_seconds=2.5,
        worker_interval_seconds=0,
        queue_limit=100,
        abuseipdb=ReputationProviderConfig(
            enabled=True,
            daily_query_limit=daily_limit,
            max_age_days=90,
        ),
        greynoise=ReputationProviderConfig(
            enabled=True,
            daily_query_limit=daily_limit,
        ),
        spamhaus=ReputationProviderConfig(
            enabled=True,
            daily_query_limit=daily_limit,
            dataset="ZEN",
        ),
        virustotal=ReputationProviderConfig(
            enabled=True,
            daily_query_limit=daily_limit,
        ),
    )


def reputation_secrets() -> ReputationSecrets:
    return ReputationSecrets(
        abuseipdb_api_key="abuse-key",
        greynoise_api_key="greynoise-key",
        spamhaus_dqs_key="spamhaus-key",
        virustotal_api_key="virustotal-key",
    )


class ReputationR12Tests(unittest.TestCase):
    def test_config_and_secrets_load_all_provider_fields(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            secrets_path = root / "secrets.toml"
            secrets_path.write_text(
                """
[reputation]
abuseipdb_api_key = "abuse"
greynoise_api_key = "grey"
spamhaus_dqs_key = "spamhaus"
virustotal_api_key = "virus"
""",
                encoding="utf-8",
            )
            config_path = root / "config.toml"
            config_path.write_text(
                f"""
[app]
secrets_path = "{secrets_path}"

[reputation]
enabled = true
cache_seconds = 43200
error_cache_seconds = 600
lookup_timeout_seconds = 4.5
worker_interval_seconds = 2
queue_limit = 500

[reputation.abuseipdb]
enabled = true
daily_query_limit = 900
max_age_days = 30

[reputation.greynoise]
enabled = true
daily_query_limit = 200

[reputation.spamhaus]
enabled = true
daily_query_limit = 700
dataset = "SBL-XBL"

[reputation.virustotal]
enabled = false
daily_query_limit = 100
""",
                encoding="utf-8",
            )

            config = load_config(config_path)
            secrets = load_secrets(secrets_path)

            self.assertTrue(config.reputation.enabled)
            self.assertEqual(config.reputation.cache_seconds, 43200)
            self.assertEqual(config.reputation.abuseipdb.max_age_days, 30)
            self.assertEqual(config.reputation.spamhaus.dataset, "SBL-XBL")
            self.assertFalse(config.reputation.virustotal.enabled)
            self.assertEqual(secrets.reputation.abuseipdb_api_key, "abuse")
            self.assertEqual(secrets.reputation.greynoise_api_key, "grey")
            self.assertEqual(secrets.reputation.spamhaus_dqs_key, "spamhaus")
            self.assertEqual(secrets.reputation.virustotal_api_key, "virus")

    def test_public_ip_validation_and_snapshot_discovery(self) -> None:
        self.assertEqual(normalize_public_ip("8.8.8.8"), "8.8.8.8")
        with self.assertRaises(ValueError):
            normalize_public_ip("10.0.0.1")
        with self.assertRaises(ValueError):
            normalize_public_ip("not-an-ip")

        snapshot = {
            "network": {
                "connections": {
                    "public_peers": [
                        {"ip": "8.8.8.8"},
                        {"ip": "10.0.0.2"},
                    ],
                    "recent_public_peers": [
                        {"ip": "1.1.1.1"},
                        {"ip": "8.8.8.8"},
                    ],
                }
            }
        }
        self.assertEqual(observed_public_ips(snapshot), ["1.1.1.1", "8.8.8.8"])

    def test_manual_query_works_while_background_probe_is_disabled(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            transport = FakeTransport()
            engine = ReputationEngine(
                reputation_config(enabled=False),
                reputation_secrets(),
                ReputationStorage(Path(folder) / "reputation.db"),
                transport=transport,
            )

            result = engine.query_ip("8.8.8.8")

            self.assertEqual(result["score"], 90)
            self.assertEqual(result["verdict"], "good")
            self.assertTrue(result["observe_only"])
            self.assertFalse(result["enforcement_enabled"])
            self.assertEqual(len(transport.calls), 4)
            self.assertIn("Key", transport.calls[0][1])
            self.assertEqual(result["provider_count"], 3)
            self.assertEqual(
                {item["provider"] for item in result["providers"]},
                {"abuseipdb", "greynoise", "spamhaus", "virustotal"},
            )
            self.assertEqual(result["observation_count"], 0)
            self.assertEqual(engine.status()["storage"]["observed_ips"], 0)
            self.assertEqual(engine.status()["storage"]["known_ips"], 1)

    def test_cached_results_do_not_repeat_provider_calls(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            transport = FakeTransport()
            engine = ReputationEngine(
                reputation_config(),
                reputation_secrets(),
                ReputationStorage(Path(folder) / "reputation.db"),
                transport=transport,
            )
            first = engine.query_ip("8.8.8.8")
            second = engine.query_ip("8.8.8.8")

            self.assertEqual(len(transport.calls), 4)
            self.assertTrue(all(item["cached"] for item in second["providers"]))
            self.assertEqual(first["score"], second["score"])

    def test_subset_query_preserves_existing_aggregate_provider_context(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            transport = FakeTransport()
            engine = ReputationEngine(
                reputation_config(),
                reputation_secrets(),
                ReputationStorage(Path(folder) / "reputation.db"),
                transport=transport,
            )
            first = engine.query_ip("8.8.8.8")
            second = engine.query_ip(
                "8.8.8.8",
                force=True,
                providers=["abuseipdb"],
            )

            self.assertEqual(first["score"], second["score"])
            self.assertEqual(second["requested_providers"], ["abuseipdb"])
            self.assertEqual(
                {item["provider"] for item in second["providers"]},
                {"abuseipdb", "greynoise", "spamhaus", "virustotal"},
            )

    def test_local_daily_safety_limit_counts_actual_attempts(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            transport = FakeTransport()
            engine = ReputationEngine(
                reputation_config(daily_limit=1),
                reputation_secrets(),
                ReputationStorage(Path(folder) / "reputation.db"),
                transport=transport,
            )
            engine.query_ip("8.8.8.8", providers=["abuseipdb"])
            second = engine.query_ip(
                "8.8.8.8",
                force=True,
                providers=["abuseipdb"],
            )

            self.assertEqual(len(transport.calls), 1)
            provider = second["providers"][0]
            self.assertEqual(provider["status"], "rate_limited")
            self.assertIn("local daily query safety limit", provider["summary"])

    def test_query_reservations_are_atomic_at_the_storage_boundary(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            storage = ReputationStorage(Path(folder) / "reputation.db")
            storage.initialize()
            now = int(time.time())

            self.assertTrue(storage.reserve_query("abuseipdb", "8.8.8.8", now, 1))
            self.assertFalse(storage.reserve_query("abuseipdb", "1.1.1.1", now, 1))
            self.assertEqual(
                storage.query_count_since("abuseipdb", now // 86400 * 86400),
                1,
            )

    def test_query_reservation_prunes_old_rate_limit_rows(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            storage = ReputationStorage(Path(folder) / "reputation.db")
            storage.initialize()
            now = int(time.time())
            old = now // 86400 * 86400 - 172800
            self.assertTrue(storage.reserve_query("abuseipdb", "8.8.8.8", old, 10))
            self.assertTrue(storage.reserve_query("abuseipdb", "1.1.1.1", now, 10))
            self.assertEqual(storage.query_count_since("abuseipdb", 0), 1)

    def test_probe_does_not_requeue_fresh_provider_results(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            transport = FakeTransport()
            engine = ReputationEngine(
                reputation_config(enabled=True),
                reputation_secrets(),
                ReputationStorage(Path(folder) / "reputation.db"),
                transport=transport,
            )
            engine.query_ip("8.8.8.8")
            self.assertFalse(engine.needs_enrichment("8.8.8.8"))
            probe = ReputationProbe(engine)
            snapshot = {
                "network": {
                    "connections": {
                        "public_peers": [{"ip": "8.8.8.8"}],
                        "recent_public_peers": [],
                    }
                }
            }
            probe.observe_snapshot(snapshot)
            time.sleep(0.05)
            probe.close()
            self.assertEqual(len(transport.calls), 4)
            self.assertEqual(engine.storage.get_ip("8.8.8.8")["observation_count"], 1)

    def test_correlated_malicious_signals_produce_low_score(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            transport = FakeTransport(malicious=True)
            engine = ReputationEngine(
                reputation_config(),
                reputation_secrets(),
                ReputationStorage(Path(folder) / "reputation.db"),
                transport=transport,
            )
            result = engine.query_ip("8.8.8.8")

            self.assertEqual(result["score"], 0)
            self.assertEqual(result["verdict"], "malicious")
            self.assertGreaterEqual(result["malicious_count"], 3)
            self.assertEqual(result["scoring_model"], "edgewatch-reputation-v2")

    def test_probe_is_nonblocking_and_does_not_mutate_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            transport = FakeTransport()
            engine = ReputationEngine(
                reputation_config(enabled=True),
                reputation_secrets(),
                ReputationStorage(Path(folder) / "reputation.db"),
                transport=transport,
            )
            probe = ReputationProbe(engine)
            snapshot = {
                "network": {
                    "connections": {
                        "public_peers": [{"ip": "8.8.8.8"}],
                        "recent_public_peers": [],
                    }
                }
            }
            original = copy.deepcopy(snapshot)
            started = time.monotonic()
            observed = probe.observe_snapshot(snapshot)
            elapsed = time.monotonic() - started
            deadline = time.monotonic() + 2
            while len(transport.calls) < 4 and time.monotonic() < deadline:
                time.sleep(0.02)
            probe.close()

            self.assertEqual(observed, 1)
            self.assertEqual(snapshot, original)
            self.assertLess(elapsed, 0.2)
            self.assertEqual(len(transport.calls), 4)
            stored = engine.storage.get_ip("8.8.8.8")
            self.assertIsNotNone(stored)
            self.assertEqual(stored["verdict"], "good")


if __name__ == "__main__":
    unittest.main()

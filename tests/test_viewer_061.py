from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from edgewatch import __asset_cache_key__, __build__, __revision__, __version__
from edgewatch.intelligent_blocking import SCHEMA as INTELLIGENT_SCHEMA
from edgewatch.protection import SCHEMA as PROTECTION_SCHEMA
from edgewatch.reputation import ReputationStorage
from edgewatch.viewer import (
    DIRECTION_PATTERNS,
    DISPLAY_STATES,
    ViewerRepository,
    connection_id,
    direction_metadata,
    display_state,
    sanitize_reason,
)


class ViewerStateTests(unittest.TestCase):
    def test_build_metadata_is_authoritative(self) -> None:
        self.assertEqual(__version__, "0.6.1")
        self.assertEqual(__revision__, "R9")
        self.assertEqual(__build__, "0.6.1 R9")
        self.assertEqual(__asset_cache_key__, "0.6.1-r9")

    def test_display_state_priority(self) -> None:
        self.assertEqual(
            display_state(activity_type="administration", trust_state="malicious", protection_state="blocked", active=True)["key"],
            "blocked",
        )
        self.assertEqual(
            display_state(activity_type="administration", trust_state="malicious", protection_state="none", active=True)["key"],
            "malicious",
        )
        self.assertEqual(
            display_state(activity_type="administration", trust_state="review", protection_state="none", active=True)["key"],
            "review",
        )
        self.assertEqual(
            display_state(activity_type="administration", trust_state="known", protection_state="none", active=True)["key"],
            "administration",
        )
        self.assertEqual(DISPLAY_STATES["review"]["color_token"], "review")
        self.assertEqual(DISPLAY_STATES["malicious"]["tone"], "danger")
        self.assertNotEqual(DISPLAY_STATES["review"]["tone"], "danger")

    def test_direction_patterns_do_not_use_status_colors(self) -> None:
        self.assertEqual(direction_metadata("inbound")["line_pattern"], "dashed")
        self.assertEqual(direction_metadata("outbound")["line_pattern"], "dotted")
        self.assertEqual(direction_metadata("mixed")["line_pattern"], "dash_dot")
        self.assertNotIn("color", DIRECTION_PATTERNS["inbound"])

    def test_sanitizer_removes_request_secrets(self) -> None:
        value = sanitize_reason(
            "Authorization: Bearer-secret https://example.test/a?token=abc&safe=1 cookie=session-value"
        )
        self.assertNotIn("Bearer-secret", value)
        self.assertNotIn("session-value", value)
        self.assertNotIn("token=abc", value)
        self.assertIn("[redacted]", value)


class ViewerRepositoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.folder = tempfile.TemporaryDirectory()
        root = Path(self.folder.name)
        self.protection = root / "protection.db"
        self.reputation = root / "reputation.db"
        with sqlite3.connect(self.protection) as db:
            db.executescript(PROTECTION_SCHEMA)
            db.executescript(INTELLIGENT_SCHEMA)
            db.execute(
                "INSERT INTO intelligent_config VALUES(1,'enforce',0,30,2592000,86400,1,1,1,'edgewatch-intelligent-blocking-v1',100,'test')"
            )
        ReputationStorage(self.reputation).initialize()
        self.repository = ViewerRepository(self.protection, self.reputation)
        self.config = SimpleNamespace(
            enabled=True,
            abuseipdb=SimpleNamespace(enabled=True),
            greynoise=SimpleNamespace(enabled=True),
            spamhaus=SimpleNamespace(enabled=False),
            virustotal=SimpleNamespace(enabled=False),
        )
        self.secrets = SimpleNamespace(
            abuseipdb_api_key="configured",
            greynoise_api_key="configured",
            spamhaus_dqs_key="",
            virustotal_api_key="",
        )

    def tearDown(self) -> None:
        self.folder.cleanup()

    @staticmethod
    def snapshot() -> dict:
        return {
            "network": {
                "connections": {
                    "public_peers": [
                        {
                            "ip": "198.51.100.176",
                            "display_name": "BRAVIA VH2",
                            "connections": 7,
                            "direction": "inbound",
                            "active": True,
                            "first_seen": 100,
                            "last_seen": 990,
                            "located": True,
                            "latitude": 38.2,
                            "longitude": -85.7,
                            "city": "Shepherdsville",
                            "region": "Kentucky",
                            "country": "United States",
                        },
                        {
                            "ip": "2603:1036:3000:18::4",
                            "connections": 1,
                            "direction": "outbound",
                            "active": True,
                            "first_seen": 100,
                            "last_seen": 990,
                            "located": True,
                            "latitude": 36.6,
                            "longitude": -78.4,
                            "city": "Boydton",
                            "region": "Virginia",
                            "country": "United States",
                        },
                    ],
                    "recent_public_peers": [
                        {
                            "ip": "203.0.113.9",
                            "connections": 0,
                            "direction": "outbound",
                            "active": False,
                            "last_seen": 900,
                        }
                    ],
                }
            },
            "plex": {
                "sessions": [
                    {"address": "198.51.100.176", "state": "playing", "title": "Movie", "player": "BRAVIA VH2"}
                ]
            },
        }

    def test_connection_fields_are_separate_and_ipv6_wrap_safe_contract(self) -> None:
        rows = self.repository.connection_summaries(self.snapshot(), now=1000)
        plex = next(item for item in rows if item["ip"] == "198.51.100.176")
        ipv6 = next(item for item in rows if item["address_family"] == "IPv6")
        self.assertEqual(plex["activity_type"], "streaming")
        self.assertEqual(plex["service_relationship"], "Plex")
        self.assertEqual(plex["trust_state"], "known")
        self.assertEqual(plex["protection_state"], "none")
        self.assertEqual(plex["connection_direction"], "inbound")
        self.assertEqual(plex["display_state"]["key"], "known")
        self.assertEqual(ipv6["trust_state"], "review")
        self.assertEqual(ipv6["display_state"]["key"], "review")
        self.assertGreater(len(ipv6["ip"]), 16)

    def test_blocked_state_has_priority_and_viewer_serialization_omits_raw_json(self) -> None:
        now = 1000
        ip = "198.51.100.176"
        with sqlite3.connect(self.protection) as db:
            db.execute(
                "INSERT INTO blocks(ip,rule_id,category,reason,source,created_at,expires_at,active,actor,occurrence_count,last_seen_at,nft_applied) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (ip, "sensitive-file-probe", "Sensitive-file probing", "token=secret must be removed", "automatic", 900, 2000, 1, "engine", 1, 900, 1),
            )
        rows = self.repository.connection_summaries(self.snapshot(), now=now)
        row = next(item for item in rows if item["ip"] == ip)
        self.assertEqual(row["display_state"]["key"], "blocked")
        detail = self.repository.connection_detail(self.snapshot(), connection_id(ip), now=now)
        self.assertIsNotNone(detail)
        serialized = repr(detail)
        self.assertNotIn("details_json", serialized)
        self.assertNotIn("token=secret", serialized)
        self.assertNotIn("api_key", serialized.lower())

    def test_protection_summary_preserves_current_intelligent_configuration(self) -> None:
        summary = self.repository.protection_summary(self.config, self.secrets, now=1000)
        self.assertEqual(summary["status"], "Protected")
        self.assertEqual(summary["mode"], "enforce")
        self.assertEqual(summary["active_blocks"], 0)
        self.assertIn(summary["reputation_health"]["status"], {"healthy", "partial"})

    def test_null_reputation_is_informational_not_a_safety_claim(self) -> None:
        rows = self.repository.connection_summaries(self.snapshot(), now=1000)
        row = next(item for item in rows if item["ip"] == "198.51.100.176")
        self.assertEqual(row["reputation_indicator"]["key"], "unavailable")
        self.assertEqual(row["reputation_indicator"]["label"], "Reputation unavailable")
        self.assertNotIn("good", row["reputation_indicator"]["label"].lower())

    def test_provider_unavailable_and_disabled_health_are_sanitized(self) -> None:
        no_keys = SimpleNamespace(
            abuseipdb_api_key="", greynoise_api_key="",
            spamhaus_dqs_key="", virustotal_api_key="",
        )
        unavailable = self.repository.provider_health(self.config, no_keys)
        self.assertEqual(unavailable["status"], "unavailable")
        self.assertEqual(unavailable["summary"], "0 of 2 enabled providers available")
        disabled_config = SimpleNamespace(enabled=False)
        disabled = self.repository.provider_health(disabled_config, no_keys)
        self.assertEqual(disabled["status"], "disabled")
        self.assertNotIn("key", repr(unavailable).lower())

    def test_recent_activity_is_bounded_grouped_and_cursor_paginated(self) -> None:
        with sqlite3.connect(self.protection) as db:
            for offset in range(8):
                db.execute(
                    "INSERT INTO audit_events(ts,event_type,ip,rule_id,detail,actor) VALUES(?,?,?,?,?,?)",
                    (1000 - offset * 61, "blocked", f"198.51.100.{offset + 1}", "probe", "Automatic protection", "engine"),
                )
            db.execute(
                "INSERT INTO audit_events(ts,event_type,ip,rule_id,detail,actor) VALUES(?,?,?,?,?,?)",
                (1000, "blocked", "198.51.100.1", "probe", "Duplicate same minute", "engine"),
            )
        page = self.repository.recent_activity(limit=5)
        self.assertEqual(len(page["items"]), 5)
        self.assertIsNotNone(page["next_cursor"])
        second = self.repository.recent_activity(limit=5, cursor=page["next_cursor"])
        self.assertLessEqual(len(second["items"]), 5)
        self.assertTrue(all("details_json" not in repr(item) for item in page["items"]))

    def test_viewer_summary_uses_active_connection_terminology(self) -> None:
        payload = self.repository.viewer_summary(self.snapshot(), self.config, self.secrets, now=1000)
        self.assertEqual(payload["connection_count"], 2)
        self.assertEqual(payload["active_connection_count"], 8)
        self.assertNotIn("sockets", repr(payload).lower())


if __name__ == "__main__":
    unittest.main()

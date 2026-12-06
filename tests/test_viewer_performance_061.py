from __future__ import annotations

import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

from edgewatch.intelligent_blocking import SCHEMA as INTELLIGENT_SCHEMA
from edgewatch.protection import SCHEMA as PROTECTION_SCHEMA
from edgewatch.reputation import ReputationStorage
from edgewatch.viewer import ViewerRepository


class ViewerPerformance061Tests(unittest.TestCase):
    def test_bounded_viewer_summary_with_production_scale_fixture(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            protection = root / "protection.db"
            reputation = root / "reputation.db"
            now = 1_752_630_000
            with sqlite3.connect(protection) as db:
                db.executescript(PROTECTION_SCHEMA)
                db.executescript(INTELLIGENT_SCHEMA)
                db.execute(
                    "INSERT INTO intelligent_config VALUES(1,'enforce',0,30,2592000,86400,1,1,1,'edgewatch-intelligent-blocking-v1',?,'test')",
                    (now,),
                )
                audit = [
                    (
                        now - i,
                        "blocked",
                        f"198.51.{i // 250}.{i % 250 + 1}",
                        "probe",
                        "significant event",
                        "engine",
                    )
                    for i in range(500)
                ]
                db.executemany(
                    "INSERT INTO audit_events(ts,event_type,ip,rule_id,detail,actor) VALUES(?,?,?,?,?,?)",
                    audit,
                )
                sql = """INSERT INTO intelligent_decisions(
                    decision_id,evaluated_at,source_ip,protection_event_id,service_id,policy_id,
                    local_risk,local_severity,reputation_score,reputation_risk,reputation_verdict,
                    reputation_confidence,reputation_evidence_age,provider_count,provider_corroboration,
                    history_risk,repeat_offense_count,combined_risk,combined_confidence,recommended_action,
                    recommended_duration,actual_action,actual_duration,enforcement_mode,enforcement_eligible,
                    human_readable_summary,reason_codes,duration_factors,policy_version,enforcement_result,
                    reputation_changed_decision,reputation_changed_duration,stale_reputation,provider_disagreement
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"""
                rows = []
                for i in range(10_000):
                    ip = f"203.0.{(i // 250) % 250}.{i % 250 + 1}"
                    rows.append(
                        (
                            f"d{i:05d}",
                            now - i,
                            ip,
                            f"e{i}",
                            "https",
                            "probe",
                            70,
                            "high",
                            80,
                            20,
                            "suspicious",
                            80,
                            60,
                            2,
                            1,
                            0,
                            0,
                            78,
                            80,
                            "block",
                            21600,
                            "block",
                            21600,
                            "enforce",
                            1,
                            "sanitized decision",
                            "[]",
                            "{}",
                            "edgewatch-intelligent-blocking-v1",
                            "applied",
                            1,
                            0,
                            0,
                            0,
                        )
                    )
                db.executemany(sql, rows)
            ReputationStorage(reputation).initialize()
            with sqlite3.connect(reputation) as db:
                rows = []
                for i in range(50):
                    ip = f"192.0.2.{i + 1}"
                    rows.append(
                        (
                            ip,
                            now - 100,
                            now,
                            now - 100,
                            now,
                            5,
                            now,
                            90,
                            10,
                            "clean",
                            "No material malicious reputation evidence was reported.",
                            2,
                            0,
                            0,
                            0,
                            "ipv4",
                            "inbound_service_client",
                            1,
                            "Eligible",
                            "{}",
                        )
                    )
                db.executemany(
                    """INSERT INTO reputation_ips(ip,first_seen,last_seen,first_observed,last_observed,observation_count,last_checked,score,reputation_risk,verdict,summary,provider_count,malicious_count,suspicious_count,error_count,address_family,security_relevance,enforcement_eligible,eligibility_reason,details_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    rows,
                )
            peers = []
            for i in range(50):
                peers.append(
                    {
                        "ip": f"192.0.2.{i + 1}",
                        "display_name": f"Client {i + 1}",
                        "connections": i % 7 + 1,
                        "direction": ("inbound", "outbound", "mixed")[i % 3],
                        "active": True,
                        "first_seen": now - 100,
                        "last_seen": now,
                        "located": True,
                        "latitude": 35 + i / 100,
                        "longitude": -85 - i / 100,
                        "city": "Example",
                        "region": "Kentucky",
                        "country": "United States",
                        "activity": {"kind": "dashboard" if i == 0 else "https"},
                    }
                )
            snapshot = {
                "network": {"connections": {"public_peers": peers, "recent_public_peers": []}},
                "plex": {"sessions": []},
            }
            config = SimpleNamespace(
                enabled=True,
                abuseipdb=SimpleNamespace(enabled=True),
                greynoise=SimpleNamespace(enabled=True),
                spamhaus=SimpleNamespace(enabled=False),
                virustotal=SimpleNamespace(enabled=False),
            )
            secrets = SimpleNamespace(
                abuseipdb_api_key="configured",
                greynoise_api_key="",
                spamhaus_dqs_key="",
                virustotal_api_key="",
            )
            repository = ViewerRepository(protection, reputation)
            started = time.perf_counter()
            payload = repository.viewer_summary(
                snapshot, config, secrets, connection_limit=50, activity_limit=12, now=now
            )
            elapsed = time.perf_counter() - started
            self.assertEqual(len(payload["connections"]), 50)
            self.assertEqual(len(payload["recent_protection_activity"]["items"]), 12)
            self.assertLess(elapsed, 2.0, f"viewer summary took {elapsed:.3f}s")
            with sqlite3.connect(protection) as db:
                plan = " ".join(
                    str(row)
                    for row in db.execute(
                        "EXPLAIN QUERY PLAN SELECT * FROM intelligent_decisions WHERE source_ip IN (?,?) ORDER BY evaluated_at DESC,decision_id DESC LIMIT 500",
                        ("192.0.2.1", "192.0.2.2"),
                    )
                )
                self.assertIn("idx_intelligent_decisions_ip", plan)


if __name__ == "__main__":
    unittest.main()

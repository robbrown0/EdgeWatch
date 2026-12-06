from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from edgewatch.intelligent_blocking import (
    IntelligentPolicy,
    calculate_duration,
    evaluate,
    initialize_schema,
    load_policy,
    provider_neutral_summary,
    store_decision,
    update_policy,
)
from edgewatch.protection import ProtectionStorage

MALICIOUS = {
    "score": 0,
    "reputation_risk": 100,
    "verdict": "malicious",
    "provider_count": 2,
    "malicious_count": 2,
    "suspicious_count": 0,
    "last_checked": 1_000,
    "security_relevance": "inbound_client",
    "enforcement_eligible": 1,
    "summary": "Corroborated malicious evidence",
}


class IntelligentBlockingTests(unittest.TestCase):
    def policy(self, **overrides):
        values = IntelligentPolicy().__dict__.copy()
        values.update(overrides)
        return IntelligentPolicy(**values)

    def decision(self, **overrides):
        values = dict(
            ip="45.148.10.60", event_key="event-1", policy_id="http-test", service_id="web",
            local_risk=45, local_severity="suspicious", base_seconds=3600, threshold_met=False,
            summary=MALICIOUS, repeat_count=1, policy=self.policy(mode="enforce"), now=1100,
        )
        values.update(overrides)
        return evaluate(**values)

    def test_schema_defaults_to_shadow(self):
        connection = sqlite3.connect(":memory:")
        connection.row_factory = sqlite3.Row
        initialize_schema(connection, now=100)
        policy = load_policy(connection)
        self.assertEqual(policy.mode, "shadow")
        self.assertFalse(policy.reputation_kill_switch)
        self.assertEqual(policy.max_reputation_contribution, 30)

    def test_reputation_only_never_blocks(self):
        decision = self.decision(local_risk=0, local_severity="low", threshold_met=False)
        self.assertEqual(decision.actual_action, "none")
        self.assertEqual(decision.recommended_action, "observe")

    def test_legacy_malicious_ip_is_not_eligible(self):
        summary = dict(MALICIOUS, security_relevance="legacy_r12", enforcement_eligible=0)
        decision = self.decision(summary=summary)
        self.assertEqual(decision.actual_action, "none")
        self.assertFalse(decision.enforcement_eligible)

    def test_outbound_dependency_is_not_eligible(self):
        summary = dict(MALICIOUS, security_relevance="outbound_dependency", enforcement_eligible=0)
        self.assertEqual(self.decision(summary=summary).actual_action, "none")

    def test_manual_query_is_not_eligible(self):
        summary = dict(MALICIOUS, security_relevance="manual_query", enforcement_eligible=0)
        self.assertEqual(self.decision(summary=summary).actual_action, "none")

    def test_suspicious_local_plus_corroborated_malicious_blocks_in_enforce(self):
        decision = self.decision()
        self.assertEqual(decision.recommended_action, "block")
        self.assertEqual(decision.actual_action, "block")
        self.assertTrue(decision.reputation_changed_decision)
        self.assertLessEqual(decision.actual_duration, 604800)

    def test_shadow_records_without_reputation_enforcement(self):
        decision = self.decision(policy=self.policy(mode="shadow"))
        self.assertEqual(decision.recommended_action, "block")
        self.assertEqual(decision.actual_action, "none")
        self.assertEqual(decision.enforcement_result, "not_applied_shadow")

    def test_confirmed_exploit_blocks_with_clean_reputation(self):
        clean = dict(MALICIOUS, score=100, reputation_risk=0, verdict="good", malicious_count=0, provider_count=1)
        decision = self.decision(local_risk=90, local_severity="confirmed", threshold_met=True, summary=clean)
        self.assertEqual(decision.actual_action, "block")
        self.assertGreaterEqual(decision.actual_duration, 3600)

    def test_provider_error_is_neutral(self):
        error = dict(MALICIOUS, score=None, reputation_risk=None, verdict="unrated", provider_count=0, malicious_count=0)
        decision = self.decision(summary=error)
        self.assertEqual(decision.combined_risk, 45)
        self.assertEqual(decision.actual_action, "none")

    def test_stale_reputation_is_neutral(self):
        stale = dict(MALICIOUS, last_checked=1)
        decision = self.decision(summary=stale, now=1000000)
        self.assertTrue(decision.stale_reputation)
        self.assertEqual(decision.combined_risk, 45)

    def test_reputation_contribution_is_capped_at_30(self):
        decision = self.decision(local_risk=50)
        self.assertLessEqual(decision.combined_risk, 80)

    def test_duration_uses_standard_bucket_and_maximum(self):
        duration, factors = calculate_duration(86400, "confirmed", provider_neutral_summary(MALICIOUS, 1100, 86400), 5, self.policy(max_auto_block_seconds=604800))
        self.assertIn(duration, {300, 900, 3600, 21600, 86400, 259200, 604800})
        self.assertLessEqual(duration, 604800)
        self.assertTrue(any(item["factor"] == "policy_bucket" for item in factors))

    def test_no_automatic_permanent_block(self):
        decision = self.decision(base_seconds=31536000, local_risk=100, local_severity="confirmed", threshold_met=True)
        self.assertIsNotNone(decision.actual_duration)
        self.assertLessEqual(decision.actual_duration, 604800)

    def test_kill_switch_preserves_deterministic_block(self):
        decision = self.decision(policy=self.policy(mode="enforce", reputation_kill_switch=True), local_risk=90, local_severity="confirmed", threshold_met=True)
        self.assertEqual(decision.actual_action, "block")
        self.assertFalse(decision.reputation_changed_duration)

    def test_policy_validation_rejects_excess_contribution(self):
        connection = sqlite3.connect(":memory:")
        connection.row_factory = sqlite3.Row
        initialize_schema(connection)
        with self.assertRaises(ValueError):
            update_policy(connection, {"max_reputation_contribution": 31}, "admin")

    def test_decision_is_persisted_before_enforcement(self):
        connection = sqlite3.connect(":memory:")
        connection.row_factory = sqlite3.Row
        initialize_schema(connection)
        decision = self.decision()
        store_decision(connection, decision)
        row = connection.execute("SELECT decision_id,enforcement_result FROM intelligent_decisions").fetchone()
        self.assertEqual(row["decision_id"], decision.decision_id)
        self.assertEqual(row["enforcement_result"], "applied")

    def test_protection_migration_preserves_existing_tables(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "protection.db"
            storage = ProtectionStorage(path, firewall_enabled=False)
            storage.initialize()
            with storage.connect() as connection:
                tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                self.assertIn("blocks", tables)
                self.assertIn("intelligent_decisions", tables)
                self.assertEqual(connection.execute("SELECT mode FROM intelligent_config WHERE id=1").fetchone()[0], "shadow")


if __name__ == "__main__":
    unittest.main()

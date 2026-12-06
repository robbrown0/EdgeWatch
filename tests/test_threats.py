from __future__ import annotations

import unittest

from edgewatch.threats import (
    THREAT_TOTAL_SCORE_CAP,
    assess_http_activity,
    merge_threat_assessments,
    threat_findings,
)


class ThreatAssessmentTests(unittest.TestCase):
    def activity(self, **overrides: object) -> dict[str, object]:
        value: dict[str, object] = {
            "ts": 1_000,
            "ip": "198.51.100.10",
            "host": "plex.example.com",
            "method": "GET",
            "path": "/identity",
            "status": 200,
            "kind": "plex",
            "user_agent": "PlexMediaServer/1.0",
        }
        value.update(overrides)
        return value

    def test_expected_plex_request_has_no_risk(self) -> None:
        result = assess_http_activity(self.activity())
        self.assertEqual(result["risk_points"], 0)
        self.assertEqual(result["level"], "none")
        self.assertIn("Plex", result["intent"])

    def test_environment_file_probe_is_high_relevance(self) -> None:
        result = assess_http_activity(
            self.activity(path="/.env", status=404, user_agent="curl/8.0", kind="https")
        )
        self.assertEqual(result["observed"]["ip"], "198.51.100.10")
        self.assertEqual(result["category"], "Secret discovery")
        self.assertGreaterEqual(result["risk_points"], 10)
        self.assertIn("http-secret-discovery", result["rule_ids"])
        self.assertNotIn("?", result["observed"]["path"])
        self.assertIn("rejected or not found", " ".join(result["evidence"]))

    def test_path_traversal_is_high_relevance(self) -> None:
        result = assess_http_activity(
            self.activity(path="/../../etc/passwd", status=403, kind="https")
        )
        self.assertEqual(result["category"], "Path traversal")
        self.assertEqual(result["confidence"], "high")

    def test_scanner_agent_alone_is_not_called_confirmed_attack(self) -> None:
        result = assess_http_activity(
            self.activity(path="/", user_agent="zgrab/0.x", kind="https", status=404)
        )
        self.assertGreater(result["risk_points"], 0)
        self.assertLessEqual(result["risk_points"], 6)
        self.assertIn("pattern", result["boundary"].lower())
        self.assertIn("not proof", result["boundary"].lower())

    def test_generic_curl_on_normal_path_is_not_flagged(self) -> None:
        result = assess_http_activity(
            self.activity(path="/identity", user_agent="curl/8.4", kind="https")
        )
        self.assertEqual(result["risk_points"], 0)

    def test_successful_sensitive_path_response_raises_relevance(self) -> None:
        rejected = assess_http_activity(
            self.activity(path="/.env", status=404, kind="https")
        )
        successful = assess_http_activity(
            self.activity(path="/.env", status=200, kind="https")
        )
        self.assertGreater(successful["risk_points"], rejected["risk_points"])
        self.assertLessEqual(successful["risk_points"], 13)

    def test_backup_word_inside_normal_path_is_not_a_secret_probe(self) -> None:
        result = assess_http_activity(
            self.activity(path="/images/backup-plan.jpg", kind="https")
        )
        self.assertEqual(result["risk_points"], 0)

    def test_cloud_metadata_pattern(self) -> None:
        result = assess_http_activity(
            self.activity(path="/latest/meta-data/iam/security-credentials/", kind="https")
        )
        self.assertEqual(result["category"], "Cloud metadata discovery")
        self.assertGreaterEqual(result["risk_points"], 10)

    def test_merge_retains_higher_risk_and_does_not_double_count_same_event(self) -> None:
        high = assess_http_activity(self.activity(path="/.env", kind="https", ts=1_000))
        low = assess_http_activity(self.activity(path="/", kind="https", ts=1_001))
        merged = merge_threat_assessments(high, low)
        self.assertEqual(merged["category"], "Secret discovery")
        same = merge_threat_assessments(merged, high)
        self.assertEqual(same["seen_count"], merged["seen_count"])

    def test_aggregate_is_recent_and_score_bounded(self) -> None:
        activities = []
        paths = [
            "/.env",
            "/../../etc/passwd",
            "/latest/meta-data/",
            "/wp-login.php",
        ]
        for index, path in enumerate(paths):
            activity = self.activity(ts=1_990 + index, path=path, kind="https", status=404)
            activity["threat"] = assess_http_activity(activity)
            activities.append(activity)
        findings = threat_findings(activities, now_epoch=2_000)
        self.assertTrue(findings)
        self.assertLessEqual(sum(int(item["score"]) for item in findings), THREAT_TOTAL_SCORE_CAP)
        self.assertLessEqual(len(findings), 3)

    def test_stale_threat_does_not_affect_current_score(self) -> None:
        activity = self.activity(ts=1, path="/.env", kind="https")
        activity["threat"] = assess_http_activity(activity)
        self.assertEqual(threat_findings([activity], now_epoch=10_000), [])


if __name__ == "__main__":
    unittest.main()

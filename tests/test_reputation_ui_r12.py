from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ReputationUiR12Tests(unittest.TestCase):
    def test_admin_workspace_contains_passive_provider_configuration_and_query_tool(self) -> None:
        script = (ROOT / "edgewatch/static/enhancements-0.5.9-r14.js").read_text(encoding="utf-8")
        for marker in (
            "Reputation providers",
            "No direct provider enforcement",
            "Enable passive background enrichment",
            "AbuseIPDB API key",
            "GreyNoise API key",
            "Spamhaus DQS key",
            "VirusTotal API key",
            "/api/v1/admin/reputation/query",
            "admin-reputation-query",
            "EdgeWatch reputation score",
            "uses the currently saved provider settings".capitalize(),
        ):
            self.assertIn(marker, script)

    def test_reputation_is_not_added_to_main_dashboard_markup(self) -> None:
        index = (ROOT / "edgewatch/static/index.html").read_text(encoding="utf-8")
        self.assertIn("enhancements-0.5.9-r14.js", index)
        self.assertIn("EdgeWatch __EDGEWATCH_BUILD__", index)
        self.assertNotIn('id="reputationScore"', index)
        self.assertNotIn('class="panel reputation', index)

    def test_reputation_backend_has_no_protection_enforcement_dependency(self) -> None:
        module = (ROOT / "edgewatch/reputation.py").read_text(encoding="utf-8")
        self.assertNotIn("ProtectionStorage", module)
        self.assertNotIn(".block(", module)
        self.assertIn('"enforcement_enabled": False', module)
        self.assertIn('"observe_only": True', module)


if __name__ == "__main__":
    unittest.main()

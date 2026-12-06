from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "edgewatch/static"


class ReputationUiR13Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.html = (STATIC / "index.html").read_text(encoding="utf-8")
        cls.script = (STATIC / "enhancements-0.5.9-r14.js").read_text(encoding="utf-8")
        cls.css = (STATIC / "enhancements-0.5.9-r14.css").read_text(encoding="utf-8")
        cls.web = (ROOT / "edgewatch/web.py").read_text(encoding="utf-8")
        cls.helper = (ROOT / "edgewatch/admin_helper.py").read_text(encoding="utf-8")

    def test_r13_assets_and_build_label_are_active(self) -> None:
        self.assertIn("enhancements-0.5.9-r14.css?v=__EDGEWATCH_ASSET_CACHE_KEY__", self.html)
        self.assertIn("enhancements-0.5.9-r14.js?v=__EDGEWATCH_ASSET_CACHE_KEY__", self.html)
        self.assertIn("EdgeWatch __EDGEWATCH_BUILD__", self.html)
        self.assertIn('"revision": __revision__', self.web)

    def test_provider_configuration_uses_edgewatch_theme_tokens(self) -> None:
        section = self.css.split("/* R13 reputation architecture", 1)[1]
        for token in ("var(--panel)", "var(--panel-strong)", "var(--line)", "var(--text)", "var(--muted)", "var(--green)", "var(--amber)", "var(--red)", "var(--cyan)"):
            self.assertIn(token, section)
        self.assertEqual(re.findall(r"#[0-9a-fA-F]{3,8}", section), [])
        self.assertNotIn("rgba(", section)

    def test_states_wrapping_responsive_and_keyboard_focus_are_present(self) -> None:
        for marker in (
            ".edgewatch-reputation-credential-state.good",
            ".edgewatch-reputation-credential-state.warn",
            ".edgewatch-reputation-credential-state.neutral",
            "overflow-wrap: anywhere",
            ":focus-visible",
            ":disabled",
            "@media (max-width: 980px)",
            "@media (max-width: 680px)",
        ):
            self.assertIn(marker, self.css)

    def test_context_eligibility_risk_and_diagnostics_are_visible(self) -> None:
        for marker in (
            "Reputation score, 100 is best",
            "Reputation risk, 100 is worst",
            "Observation context",
            "Observation source",
            "Direction",
            "Local service",
            "Local port",
            "Remote port",
            "Protection event present",
            "Enforcement eligibility",
            "Eligibility reason",
            "Reputation diagnostics",
            "Unknown direction IPs",
            "Not applicable checks",
        ):
            self.assertIn(marker, self.script)

    def test_capability_and_retention_controls_are_exposed(self) -> None:
        for marker in (
            "supports_ipv4",
            "supports_ipv6",
            "Detailed observation retention, days",
            "Provider query history retention, days",
            "Cleanup interval, seconds",
            "Cleanup batch size",
        ):
            self.assertIn(marker, self.script + self.helper)

    def test_secrets_remain_masked_and_are_not_serialized_into_runtime_status(self) -> None:
        self.assertIn('type = "password"', self.script)
        self.assertIn("credential_configured", self.helper)
        runtime_section = self.helper.split("def _validate_reputation_candidate", 1)[1].split("def _secret_value", 1)[0]
        self.assertNotIn('"abuseipdb_api_key": secrets.reputation.abuseipdb_api_key', runtime_section)
        self.assertNotIn('"greynoise_api_key": secrets.reputation.greynoise_api_key', runtime_section)

    def test_reputation_remains_out_of_main_dashboard(self) -> None:
        self.assertNotIn('id="reputationScore"', self.html)
        self.assertNotIn('class="panel reputation', self.html)


if __name__ == "__main__":
    unittest.main()

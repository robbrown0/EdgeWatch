from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "edgewatch/static"


class ReputationUiR14Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = (STATIC / "index.html").read_text()
        cls.js = (STATIC / "enhancements-0.5.9-r14.js").read_text()
        cls.css = (STATIC / "enhancements-0.5.9-r14.css").read_text()

    def test_r14_is_active_and_r13_assets_are_retained_for_rollback_reference(self):
        self.assertIn("enhancements-0.5.9-r14.js?v=__EDGEWATCH_ASSET_CACHE_KEY__", self.html)
        self.assertIn("enhancements-0.5.9-r14.css?v=__EDGEWATCH_ASSET_CACHE_KEY__", self.html)
        self.assertIn("EdgeWatch __EDGEWATCH_BUILD__", self.html)
        self.assertTrue((STATIC / "enhancements-0.5.9-r13.js").is_file())
        self.assertTrue((STATIC / "enhancements-0.5.9-r13.css").is_file())

    def test_three_admin_reputation_views_and_live_controls_exist(self):
        for marker in ("Configuration", "Live Activity", "Provider Health", "Pause live polling", "Resume live polling",
                       "Auto-scroll", "Refresh now", "5000", "after_id"):
            self.assertIn(marker, self.js)

    def test_filters_detail_timeline_and_safety_boundary_exist(self):
        for marker in ("address_family", "observation_source", "enforcement_eligible",
                       "/api/v1/admin/reputation/activity", "/detail", "/timeline",
                       "Cached evidence only", "Intelligent Blocking: ${modeLabel}"):
            self.assertIn(marker, self.js)

    def test_accessibility_responsive_and_theme_contract(self):
        section = self.css.split("/* EdgeWatch 0.5.9 R14 reputation operations workspace */", 1)[1]
        self.assertIn(":focus-visible", section)
        self.assertIn("@media (max-width: 860px)", section)
        self.assertIn("overflow-wrap: anywhere", section)
        self.assertEqual(re.findall(r"#[0-9a-fA-F]{3,8}|rgba?\(|hsla?\(", section), [])
        for token in ("var(--panel)", "var(--panel-strong)", "var(--line)", "var(--text)",
                      "var(--muted)", "var(--green)", "var(--amber)", "var(--red)", "var(--cyan)"):
            self.assertIn(token, section)

    def test_main_dashboard_remains_unchanged(self):
        self.assertNotIn('id="reputationScore"', self.html)
        self.assertNotIn('class="panel reputation', self.html)


if __name__ == "__main__":
    unittest.main()

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

class IntelligentUiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.js = (ROOT / "edgewatch/static/app.js").read_text()
        cls.r14js = (ROOT / "edgewatch/static/enhancements-0.5.9-r14.js").read_text()
        cls.css = (ROOT / "edgewatch/static/enhancements-0.5.9-r14.css").read_text()

    def test_shared_ip_action_component(self):
        self.assertIn("function edgewatchIpActionComponent", self.js)
        self.assertIn("Allow for 24 Hours", self.js)
        self.assertIn("Allow Indefinitely", self.js)

    def test_active_block_rows_have_links_not_duplicate_actions(self):
        self.assertIn("edgewatch-ip-link", self.js)
        self.assertIn("edgewatchOpenBlockDetail", self.js)
        self.assertIn("edgewatch-active-block-detail", self.js)

    def test_live_activity_uses_split_panes(self):
        self.assertIn("edgewatch-reputation-live-split", self.r14js)
        self.assertIn("edgewatch-reputation-control-pane", self.css)
        self.assertIn("edgewatch-reputation-results-pane", self.css)

    def test_desktop_actions_are_side_by_side(self):
        self.assertIn("flex-wrap: nowrap", self.css)
        self.assertIn("@media (max-width: 680px)", self.css)

    def test_intelligent_blocking_admin_controls(self):
        self.assertIn("renderEdgewatchIntelligentBlocking", self.js)
        self.assertIn("Enable Enforce mode?", self.js)
        self.assertIn("Emergency reputation-influence kill switch", self.js)

    def test_management_build_is_loaded_from_health(self):
        self.assertIn('id = "edgewatchManagementBuild"', self.r14js)
        self.assertIn('fetch("/healthz"', self.r14js)
        self.assertIn('meta[name="edgewatch-build"]', self.r14js)
        self.assertNotIn('EdgeWatch 0.5.9 R14', self.r14js)

    def test_reputation_ui_uses_intelligent_blocking_mode(self):
        self.assertIn('/api/v1/admin/protection/intelligent/config', self.r14js)
        self.assertIn('Intelligent Blocking: ${modeLabel}', self.r14js)
        self.assertIn('Contextually eligible when qualifying local inbound evidence exists', self.r14js)
        self.assertIn('Evidence only', self.r14js)
        self.assertNotIn('Potentially eligible in a future release', self.r14js)
        self.assertNotIn('No reputation result can create, extend, or modify a firewall block in R14.', self.r14js)

    def test_tablet_live_activity_stacks_without_overlay(self):
        self.assertIn('@media (max-width: 1180px)', self.css)
        self.assertIn('.edgewatch-reputation-control-pane { position: static; max-height: none; overflow: visible; }', self.css)
        self.assertIn('.edgewatch-reputation-control-pane .edgewatch-reputation-filter-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }', self.css)

if __name__ == "__main__":
    unittest.main()

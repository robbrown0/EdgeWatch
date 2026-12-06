from __future__ import annotations

import unittest
from pathlib import Path


class AdminUiR8CompatibilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.root = Path(__file__).resolve().parents[1]
        cls.static = cls.root / "edgewatch/static"
        cls.html = (cls.static / "index.html").read_text(encoding="utf-8")
        cls.app = (cls.static / "app.js").read_text(encoding="utf-8")
        cls.script = (cls.static / "enhancements-0.5.9-r14.js").read_text(encoding="utf-8")
        cls.css = (cls.static / "enhancements-0.5.9-r14.css").read_text(encoding="utf-8")
        cls.helper = (cls.root / "edgewatch/admin_helper.py").read_text(encoding="utf-8")

    def test_r8_administration_requirements_are_carried_forward(self) -> None:
        for marker in (
            'openManagementWorkspace("administration")',
            "Dashboard preferences and active sessions",
            "Active monitor users",
            "Linode account and firewall",
            "Linode instance ID",
            "Cloud Firewall ID",
            "edgewatchAdminLinodeId",
            "edgewatchAdminFirewallId",
            "workspace.inert = true",
            "workspace.inert = false",
            "closeTimer",
        ):
            self.assertIn(marker, self.script)
        self.assertIn('"linode_config"', self.helper)
        self.assertIn('"linode_id"', self.helper)
        self.assertIn('"firewall_id"', self.helper)

    def test_closed_workspace_remains_non_interactive(self) -> None:
        for marker in (
            ".edgewatch-management-workspace[hidden]",
            "display: none !important",
            "pointer-events: none !important",
            ".edgewatch-management-workspace:not(.open)",
        ):
            self.assertIn(marker, self.css)

    def test_r12_is_the_only_loaded_revision_specific_workspace(self) -> None:
        self.assertIn("EdgeWatch __EDGEWATCH_BUILD__", self.html)
        self.assertIn("enhancements-0.5.9-r14.js?v=__EDGEWATCH_ASSET_CACHE_KEY__", self.html)
        self.assertNotIn("enhancements-0.5.9-r8.js?v=0.5.9-r8", self.html)


if __name__ == "__main__":
    unittest.main()

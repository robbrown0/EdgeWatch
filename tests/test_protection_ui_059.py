from __future__ import annotations

import unittest
from pathlib import Path


class ProtectionUi059Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parents[1]
        cls.app = (root / "edgewatch/static/app.js").read_text(encoding="utf-8")
        cls.css = (root / "edgewatch/static/enhancements-0.5.8.css").read_text(encoding="utf-8")
        cls.web = (root / "edgewatch/web.py").read_text(encoding="utf-8")
        cls.index = (root / "edgewatch/static/index.html").read_text(encoding="utf-8")
        cls.helper = (root / "edgewatch/admin_helper.py").read_text(encoding="utf-8")

    def test_management_sections_are_present(self):
        for label in ("Overview", "Policies", "Active blocks", "Block history", "Allow list", "Audit log"):
            self.assertIn(label, self.app)
        for action in ("Block IP", "Allow for 24 Hours", "Allow Indefinitely", "Remove exception"):
            self.assertIn(action, self.app)

    def test_gear_is_the_only_admin_entry_point_and_build_label_exists(self):
        self.assertNotIn('id="protectionButton"', self.index)
        self.assertIn('id="settingsButton"', self.index)
        self.assertIn('aria-label="Open EdgeWatch settings"', self.index)
        self.assertIn('EdgeWatch __EDGEWATCH_BUILD__', self.index)
        self.assertIn('?v=__EDGEWATCH_ASSET_CACHE_KEY__', self.index)
        self.assertIn('openEdgewatchProtectionDrawer', self.app)
        self.assertIn('edgewatchOpenProtectionWorkspaceR11', self.app)
        self.assertIn('"revision": __revision__', self.web)
        self.assertIn('request.url.path == "/"', self.web)

    def test_management_api_routes_are_wired(self):
        for path in (
            "/api/v1/admin/protection",
            "/api/v1/admin/protection/policy",
            "/api/v1/admin/protection/block",
            "/api/v1/admin/protection/allow",
            "/api/v1/admin/protection/unblock",
            "/api/v1/admin/protection/exception/remove",
        ):
            self.assertIn(path, self.web + self.app)
        self.assertIn('action == "protection-unblock"', self.helper)
        self.assertIn('action == "protection-exception-remove"', self.helper)

    def test_responsive_protection_css_exists(self):
        for selector in (
            ".edgewatch-protection-center",
            ".edgewatch-protection-summary-grid",
            ".edgewatch-protection-tabs",
            ".edgewatch-protection-table-wrap",
            ".edgewatch-protection-policy-fields",
        ):
            self.assertIn(selector, self.css)
        self.assertIn("overflow:auto", self.css)
        self.assertIn("@media (max-width:520px)", self.css)


if __name__ == "__main__":
    unittest.main()

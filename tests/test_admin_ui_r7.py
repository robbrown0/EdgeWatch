from __future__ import annotations

import unittest
from pathlib import Path


class AdminUiR7CompatibilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.root = Path(__file__).resolve().parents[1]
        cls.static = cls.root / "edgewatch/static"
        cls.html = (cls.static / "index.html").read_text(encoding="utf-8")
        cls.app = (cls.static / "app.js").read_text(encoding="utf-8")
        cls.script = (cls.static / "enhancements-0.5.9-r14.js").read_text(encoding="utf-8")
        cls.css = (cls.static / "enhancements-0.5.9-r14.css").read_text(encoding="utf-8")

    def test_current_revision_supersedes_r7_asset_entrypoints(self) -> None:
        self.assertIn("enhancements-0.5.9-r14.css?v=__EDGEWATCH_ASSET_CACHE_KEY__", self.html)
        self.assertIn("enhancements-0.5.9-r14.js?v=__EDGEWATCH_ASSET_CACHE_KEY__", self.html)
        self.assertIn("EdgeWatch __EDGEWATCH_BUILD__", self.html)
        self.assertNotIn("enhancements-0.5.9-r7.css?v=0.5.9-r7", self.html)
        self.assertNotIn("enhancements-0.5.9-r7.js?v=0.5.9-r7", self.html)

    def test_r7_full_page_workspace_contract_is_carried_forward(self) -> None:
        self.assertIn("edgewatchOpenProtectionWorkspaceR11", self.app)
        self.assertIn("edgewatchOpenSettingsDrawerR11", self.app)
        for marker in (
            "edgewatchManagementWorkspace",
            "Back to dashboard",
            "Protection Center",
            "Integration credentials",
            "position: fixed",
            "inset: 0",
            "body.edgewatch-management-open",
        ):
            source = self.css if marker in {"position: fixed", "inset: 0", "body.edgewatch-management-open"} else self.script
            self.assertIn(marker, source)


if __name__ == "__main__":
    unittest.main()

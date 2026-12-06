from __future__ import annotations

import unittest
from pathlib import Path


class Frontend057Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.root = Path(__file__).resolve().parents[1]
        cls.static = cls.root / "edgewatch/static"
        cls.html = (cls.static / "index.html").read_text(encoding="utf-8")
        cls.javascript = (cls.static / "enhancements-0.5.7.js").read_text(encoding="utf-8")
        cls.css = (cls.static / "enhancements-0.5.7.css").read_text(encoding="utf-8")

    def test_assets_load_after_base_and_056_enhancements(self) -> None:
        self.assertIn("/static/enhancements-0.5.7.css?v=__EDGEWATCH_ASSET_CACHE_KEY__", self.html)
        self.assertIn("/static/enhancements-0.5.7.js?v=__EDGEWATCH_ASSET_CACHE_KEY__", self.html)
        self.assertLess(self.html.index("enhancements-0.5.6.css"), self.html.index("enhancements-0.5.7.css"))
        self.assertLess(self.html.index("enhancements-0.5.6.js"), self.html.index("enhancements-0.5.7.js"))

    def test_operations_panel_hooks_exist(self) -> None:
        for identifier in (
            "operationsOverview",
            "operationsSummary",
            "operationsSummaryGrid",
            "operationsIssueCount",
            "operationsIssueList",
        ):
            self.assertIn(f'id="{identifier}"', self.html)
        self.assertIn("renderOperations(snapshot)", self.javascript)
        self.assertIn("openOperationsDrawer", self.javascript)
        self.assertIn("renderOperationsTopology", self.javascript)

    def test_current_snapshot_storage_boundary_is_visible(self) -> None:
        self.assertIn("adds no new history, request retention, or polling", self.html)
        self.assertIn("No additional history is retained", self.javascript)

    def test_unknown_checks_are_visible_as_attention_items(self) -> None:
        self.assertIn('["degraded", "unavailable", "unknown"]', self.javascript)
        self.assertIn("dependency item", self.javascript)

    def test_responsive_layout_and_text_wrapping_rules_exist(self) -> None:
        self.assertIn("operations-summary-grid", self.css)
        self.assertIn(".operations-overview-panel .summary-badge", self.css)
        self.assertIn("white-space: nowrap", self.css)
        self.assertIn("operations-issue-list", self.css)
        self.assertIn("overflow-wrap: anywhere", self.css)
        self.assertIn("@media (max-width: 640px)", self.css)


if __name__ == "__main__":
    unittest.main()

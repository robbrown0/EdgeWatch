from __future__ import annotations

import unittest
from pathlib import Path


class Frontend056Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.root = Path(__file__).resolve().parents[1]
        cls.static = cls.root / "edgewatch" / "static"

    def test_056_enhancement_assets_remain_loaded_after_base_assets(self) -> None:
        html = (self.static / "index.html").read_text(encoding="utf-8")
        self.assertIn("/static/enhancements-0.5.6.css?v=__EDGEWATCH_ASSET_CACHE_KEY__", html)
        self.assertIn("/static/enhancements-0.5.6.js?v=__EDGEWATCH_ASSET_CACHE_KEY__", html)
        self.assertLess(html.index("/static/app.css"), html.index("enhancements-0.5.6.css"))
        self.assertLess(html.index("/static/app.js"), html.index("enhancements-0.5.6.js"))

    def test_connection_layout_and_muted_summary_hooks_remain_available(self) -> None:
        javascript = (self.static / "enhancements-0.5.6.js").read_text(encoding="utf-8")
        css = (self.static / "enhancements-0.5.6.css").read_text(encoding="utf-8")
        self.assertIn("Connection assessment", javascript)
        self.assertIn("Risk impact", javascript)
        self.assertIn("muted item", javascript)
        self.assertIn("Why EdgeWatch thinks this", javascript)
        self.assertIn("connection-insight-grid", css)
        self.assertIn("overflow-wrap: anywhere", css)


if __name__ == "__main__":
    unittest.main()

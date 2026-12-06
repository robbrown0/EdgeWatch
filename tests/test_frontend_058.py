from __future__ import annotations

import unittest
from pathlib import Path


class Frontend058Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.root = Path(__file__).resolve().parents[1]
        cls.static = cls.root / "edgewatch/static"
        cls.html = (cls.static / "index.html").read_text(encoding="utf-8")
        cls.app = (cls.static / "app.js").read_text(encoding="utf-8")
        cls.operations = (cls.static / "enhancements-0.5.7.js").read_text(encoding="utf-8")
        cls.css = (cls.static / "enhancements-0.5.8.css").read_text(encoding="utf-8")

    def test_058_assets_load_once_after_prior_enhancements(self) -> None:
        for kind in ("css", "js"):
            asset = f"enhancements-0.5.8.{kind}?v=__EDGEWATCH_ASSET_CACHE_KEY__"
            self.assertEqual(self.html.count(asset), 1)
        self.assertLess(self.html.index("enhancements-0.5.7.css"), self.html.index("enhancements-0.5.8.css"))
        self.assertLess(self.html.index("enhancements-0.5.7.js"), self.html.index("enhancements-0.5.8.js"))

    def test_local_streams_are_explicit_and_clickable(self) -> None:
        self.assertIn('id="localStreamCard"', self.html)
        self.assertIn('id="localStreamingCount"', self.html)
        self.assertIn("streamCounts.localCount", self.app)
        self.assertIn('openStreamClientsDrawer(state.snapshot, { scope: "local" })', self.app)
        self.assertIn("Local stream clients", self.app)

    def test_role_is_displayed_and_admin_console_is_admin_only(self) -> None:
        self.assertIn('[\n          "EdgeWatch role",', self.app)
        self.assertIn("edgewatchIdentity.isAdmin", self.app)
        self.assertIn('"Administration"', self.app)
        self.assertIn("renderEdgewatchAdminConsole", self.app)
        self.assertIn("/api/v1/admin/config", self.app)
        self.assertIn("Existing values are never shown", self.app)
        self.assertNotIn("Reveal token", self.app)
        self.assertNotIn("type = \"text\"; // secret", self.app)

    def test_technical_evidence_uses_human_labels_and_consistent_values(self) -> None:
        for expected in (
            'PasswordAuthentication: "Password authentication"',
            'PermitRootLogin: "Permit root login"',
            'PubkeyAuthentication: "Public key authentication"',
            'MaxAuthTries: "Maximum authentication tries"',
            'AllowUsers: "Allowed users"',
            'AllowGroups: "Allowed groups"',
            'if (/^(yes|true|enabled)$/i.test(text)) return "Yes"',
            'if (/^(no|false|disabled)$/i.test(text)) return "No"',
        ):
            self.assertIn(expected, self.app)

    def test_topology_text_is_wrapped_and_hard_clipped_inside_every_node(self) -> None:
        self.assertIn("function topologyTextLines", self.operations)
        self.assertIn('const clip = svgNode("clipPath"', self.operations)
        self.assertIn('"clip-path": `url(#${clipId})`', self.operations)
        self.assertIn("box.width - 24", self.operations)
        self.assertIn("box.height - 16", self.operations)
        self.assertIn("serviceNodes.length <= 3 ? 110 : 96", self.operations)

    def test_admin_console_layout_is_responsive(self) -> None:
        self.assertIn(".edgewatch-admin-console", self.css)
        self.assertIn(".edgewatch-admin-editor", self.css)
        self.assertIn(".edgewatch-secret-grid", self.css)
        self.assertIn("overflow-wrap: anywhere", self.css)
        self.assertIn("@media (max-width: 720px)", self.css)
        self.assertIn("@media (max-width: 520px)", self.css)


if __name__ == "__main__":
    unittest.main()

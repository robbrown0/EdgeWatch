from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "edgewatch" / "static"


class ViewerFrontendContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.index = (ROOT / "index.html").read_text()
        cls.status = (ROOT / "viewer-status-0.6.1-r1.js").read_text()
        cls.dashboard = (ROOT / "viewer-dashboard-0.6.1-r1.js").read_text()
        cls.map = (ROOT / "maplibre-edgewatch.js").read_text()
        cls.css = (ROOT / "viewer-dashboard-0.6.1-r1.css").read_text()

    def test_connections_wording_and_viewer_sections(self) -> None:
        self.assertIn("EdgeWatch Connections", self.index)
        self.assertIn("Live clients and services currently connected through this EdgeWatch node.", self.index)
        self.assertIn("Edge Protection", self.index)
        self.assertIn("Recent Protection Activity", self.index)
        self.assertNotIn("Who is connected to the VPS now", self.index)

    def test_status_colors_are_centralized_and_review_is_not_red(self) -> None:
        self.assertIn('review: Object.freeze({ key: "review"', self.status)
        self.assertIn('color: "#f59e0b"', self.status)
        self.assertIn('malicious: Object.freeze', self.status)
        self.assertIn('blocked: Object.freeze', self.status)
        self.assertIn("EdgeWatchViewerStatus", self.map)
        self.assertIn("EdgeWatchViewerStatus", self.dashboard)

    def test_world_map_keeps_original_geoip_accuracy_and_uses_fixed_routes(self) -> None:
        self.assertIn('routeLayerId: "edgewatch-routes"', self.map)
        self.assertIn('routeColor: "#22d3ee"', self.map)
        self.assertIn("routeWidth: 2", self.map)
        self.assertIn("routeDashArray: Object.freeze([6, 4])", self.map)
        self.assertIn('map.on("click", MAP_CONTRACT.routeLayerId, openPeer)', self.map)
        self.assertNotIn("edgewatch-routes-inbound", self.map)

        # GeoIP accuracy areas predate R2 and remain a separate, restrained overlay.
        self.assertIn('accuracy: "edgewatch-accuracy"', self.map)
        self.assertIn('accuracyFillLayerId: "edgewatch-accuracy-fill"', self.map)
        self.assertIn('accuracyLineLayerId: "edgewatch-accuracy-line"', self.map)
        self.assertIn("function accuracyPolygon(peer)", self.map)
        self.assertIn(".map(accuracyPolygon)", self.map)
        self.assertIn("?.setData(collections.accuracy)", self.map)

        # Endpoint and route dimensions are constants, never connection-count expressions.
        self.assertIn("peerRadius: 7", self.map)
        self.assertIn("clusterRadius: 11", self.map)
        self.assertIn('"circle-radius": MAP_CONTRACT.peerRadius', self.map)
        self.assertIn('"circle-radius": MAP_CONTRACT.clusterRadius', self.map)
        self.assertIn("Cyan dashed connection", self.index)

    def test_selection_stays_in_viewer_dashboard_without_map_mutation(self) -> None:
        self.assertIn("selectedConnectionId", self.dashboard)
        self.assertIn("selectConnectionByIp", self.dashboard)
        self.assertIn("scrollIntoView", self.dashboard)
        self.assertNotIn("EdgeWatchMapLibre", self.dashboard)
        self.assertNotIn("connectionMapLibre", self.dashboard)
        self.assertNotIn("mapSummary", self.dashboard)
        self.assertIn("selectedConnectionId", self.map)

    def test_viewer_has_no_administrator_actions(self) -> None:
        forbidden = ["protection-block", "protection-allow", "reputation-query", "api_key", "details_json"]
        for value in forbidden:
            self.assertNotIn(value, self.dashboard)

    def test_mobile_and_tablet_layout_contract(self) -> None:
        self.assertIn("@media (max-width: 1000px)", self.css)
        self.assertIn("@media (max-width: 720px)", self.css)
        self.assertIn("overflow-wrap: anywhere", self.css)
        self.assertIn("min-height: 44px", self.css)
        self.assertIn(".dashboard-grid > .viewer-protection-panel", self.css)
        self.assertIn("grid-column: span 6", self.css)
        self.assertIn("@media (max-width: 1180px)", self.css)
        self.assertIn("grid-column: span 12 !important", self.css)

    def test_build_cache_placeholders_are_used(self) -> None:
        self.assertIn("__EDGEWATCH_BUILD__", self.index)
        self.assertIn("__EDGEWATCH_ASSET_CACHE_KEY__", self.index)
        self.assertNotIn("0.6.0-r6", self.index)


if __name__ == "__main__":
    unittest.main()

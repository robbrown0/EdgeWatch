from __future__ import annotations

import json
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "edgewatch" / "static"


class R5UIContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.index = (STATIC / "index.html").read_text()
        cls.app = (STATIC / "app.js").read_text()
        cls.app_css = (STATIC / "app.css").read_text()
        cls.map_js = (STATIC / "maplibre-edgewatch.js").read_text()
        cls.viewer = (STATIC / "viewer-dashboard-0.6.1-r1.js").read_text()

    def test_r5_identity_and_cache_contract(self) -> None:
        metadata = json.loads((ROOT / "BUILD_METADATA.json").read_text())
        self.assertEqual((ROOT / "VERSION").read_text().strip(), "0.6.1")
        self.assertEqual((ROOT / "REVISION").read_text().strip(), "R9")
        self.assertEqual(metadata["build"], "0.6.1 R9")
        self.assertEqual(metadata["asset_cache_key"], "0.6.1-r9")
        self.assertNotIn("0.6.1-r2-connection-owner-1", self.index)
        self.assertNotIn("0.6.1-r2-connection-owner-1", self.app)
        self.assertIn('/static/app.js?v=__EDGEWATCH_ASSET_CACHE_KEY__', self.index)

    def test_app_is_the_only_world_map_owner(self) -> None:
        self.assertIn("EdgeWatchAppOwnsWorldMap", self.app)
        self.assertIn("EdgeWatchViewerDashboardOwnsConnections", self.app)
        for forbidden in (
            "EdgeWatchMapLibre",
            "connectionMapLibre",
            "mapSummary",
            "mapNote",
            "fitBounds",
        ):
            self.assertNotIn(forbidden, self.viewer)
        self.assertIn("selectConnectionByIp", self.viewer)

    def test_r2_render_stability_shim_is_removed(self) -> None:
        self.assertNotIn("EDGEWATCH_RENDER_STABILITY_R2", self.index)
        self.assertNotIn("MutationObserver", self.index)
        self.assertNotIn("ResizeObserver", self.index)
        self.assertNotIn("window.scrollBy", self.index)
        self.assertNotIn("edgewatch.visual-mode.r2", self.index)

    def test_world_map_is_default_and_mode_only_changes_on_user_control(self) -> None:
        self.assertRegex(
            self.index,
            r'<button type="button" class="active" data-map-mode="world" aria-pressed="true">World map</button>',
        )
        self.assertRegex(
            self.index,
            r'<button type="button" data-map-mode="topology" aria-pressed="false">Edge topology</button>',
        )
        self.assertIn('mapMode: "world"', self.app)
        self.assertEqual(len(re.findall(r"state\.mapMode\s*=(?!=)", self.app)), 1)
        self.assertIn("state.mapMode = button.dataset.mapMode", self.app)

    def test_fixed_route_and_endpoint_contract(self) -> None:
        self.assertIn('routeLayerId: "edgewatch-routes"', self.map_js)
        self.assertIn('routeColor: "#22d3ee"', self.map_js)
        self.assertIn("routeWidth: 2", self.map_js)
        self.assertIn("routeDashArray: Object.freeze([6, 4])", self.map_js)
        self.assertIn("peerRadius: 7", self.map_js)
        self.assertIn("clusterRadius: 11", self.map_js)
        self.assertIn('accuracy: "edgewatch-accuracy"', self.map_js)
        self.assertIn('accuracyFillLayerId: "edgewatch-accuracy-fill"', self.map_js)
        self.assertIn('accuracyLineLayerId: "edgewatch-accuracy-line"', self.map_js)
        self.assertIn("accuracyMaxRadiusKm: 1000", self.map_js)
        self.assertIn("function accuracyPolygon(peer)", self.map_js)
        self.assertIn("accuracyRadiusKm: number(", self.app)
        self.assertIn("original MaxMind GeoIP accuracy radius", self.app)
        self.assertNotRegex(self.map_js, r'"line-width"\s*:\s*\[')
        self.assertNotRegex(self.map_js, r'"circle-radius"\s*:\s*\[')
        self.assertIn("stroke: var(--cyan); stroke-width: 2", self.app_css)
        self.assertIn("stroke-dasharray: 6 4", self.app_css)
        self.assertIn('"stroke-width": "2"', self.app)
        self.assertIn("r: 6", self.app)

    def test_refreshes_preserve_map_camera(self) -> None:
        self.assertIn("if (loaded && !cameraInitialized) fit(false);", self.map_js)
        self.assertEqual(self.map_js.count("map.fitBounds("), 1)
        select_body = self.map_js[
            self.map_js.index("  function select(") : self.map_js.index("  function clearSelection(")
        ]
        self.assertNotIn("fitBounds", select_body)
        self.assertNotIn("easeTo", select_body)
        render_body = self.map_js[
            self.map_js.index("  async function render(") : self.map_js.index("  function select(")
        ]
        self.assertNotIn("changed", render_body)
        self.assertNotIn("signature", render_body)

    def test_streaming_activity_precedes_map_and_cards_precede_stats(self) -> None:
        streaming = self.index.index('id="streamingActivityPanel"')
        world_map = self.index.index('class="panel span-8 map-panel"')
        cards = self.index.index('id="streamGrid"', streaming)
        stats = self.index.index('id="streamSummary"', streaming)
        self.assertLess(streaming, world_map)
        self.assertLess(cards, stats)
        for label in (
            "Streams",
            "Direct Play",
            "Direct Stream",
            "Transcode",
            "Estimated Bandwidth",
        ):
            self.assertIn(f'"{label}"', self.app)
        self.assertIn('aria-label="Currently playing content"', self.index)
        self.assertIn('aria-label="Streaming Activity statistics"', self.index)

    def test_twenty_refresh_map_harness(self) -> None:
        result = subprocess.run(
            ["node", "tests/maplibre_refresh_harness.js"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        payload = json.loads(result.stdout.strip().splitlines()[-1])
        self.assertEqual(payload["refreshes"], 20)
        self.assertEqual(payload["mapInstances"], 1)
        self.assertEqual(payload["automaticCameraFits"], 1)
        self.assertTrue(payload["explicitFitVerified"])
        self.assertEqual(payload["accuracyFeatures"], 2)
        self.assertEqual(payload["accuracyPolygonPoints"], 49)


if __name__ == "__main__":
    unittest.main()

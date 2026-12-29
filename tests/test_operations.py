from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from edgewatch.config import AppConfig, TopologyService
from edgewatch.operations import build_operations


def base_snapshot() -> dict[str, object]:
    return {
        "version": "0.6.1",
        "system": {
            "disk_percent": 42.0,
            "inode_percent": 12.0,
            "memory_percent": 36.0,
        },
        "network": {
            "connections": {
                "public_peer_count": 2,
                "public_connection_count": 3,
                "internal_connection_count": 1,
                "established": 6,
            }
        },
        "security": {
            "services": [
                {"name": "caddy", "active": True, "state": "active", "detail": ""},
                {"name": "edgewatch-agent", "active": True, "state": "active", "detail": ""},
                {"name": "edgewatch-web", "active": True, "state": "active", "detail": ""},
                {"name": "wg-quick@wg0", "active": True, "state": "active", "detail": ""},
                {"name": "ssh", "active": True, "state": "active", "detail": ""},
            ]
        },
        "url_checks": [
            {
                "name": "Media public",
                "url": "https://media.example.com",
                "ok": True,
                "status": 200,
                "latency_ms": 18,
                "detail": "reachable",
                "certificate": {"days_remaining": 70.0, "expires_at": "2026-09-21T00:00:00+00:00"},
                "certificate_warn_days": 21,
            }
        ],
        "wireguard": [
            {
                "name": "Media Node",
                "online": True,
                "latest_handshake": "2026-07-14T00:00:00+00:00",
            }
        ],
        "linode_firewall": {
            "enabled": True,
            "ok": True,
            "status": "enabled",
            "attached": True,
            "inbound_policy": "DROP",
        },
        "dns_alignment": [
            {"hostname": "media.example.com", "addresses": ["203.0.113.10"], "matches_interface": True}
        ],
        "geoip": {
            "city_available": True,
            "asn_available": True,
            "files": [{"stale": False}],
        },
        "posture": {"insights": []},
    }


class OperationsTests(unittest.TestCase):
    def make_static(self, root: Path) -> Path:
        static = root / "static"
        for relative in (
            "vendor/maplibre-gl-csp.js",
            "vendor/maplibre-gl-csp-worker.js",
            "vendor/pmtiles.js",
            "maps/sprites/v4/dark.json",
            "maps/fonts/Noto Sans Regular/0-255.pbf",
        ):
            path = static / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("fixture\n", encoding="utf-8")
        archive = static / "maps/edgewatch.pmtiles"
        archive.parent.mkdir(parents=True, exist_ok=True)
        archive.write_bytes(b"P" * 256)
        return static

    def test_healthy_snapshot_has_no_added_storage_or_history_contract(self) -> None:
        config = AppConfig(
            topology_services=(
                TopologyService(
                    name="Media",
                    eyebrow="MEDIA",
                    peer_name="Media Node",
                    check_names=("Media public",),
                    path="wireguard",
                    link_label="Plex",
                ),
            )
        )
        with tempfile.TemporaryDirectory() as folder:
            operations = build_operations(base_snapshot(), config, self.make_static(Path(folder)))

        self.assertEqual(operations["version"], "0.6.1")
        self.assertEqual(operations["scope"], "current_snapshot_only")
        self.assertEqual(operations["storage_impact"], "none")
        self.assertEqual(operations["overall"]["status"], "healthy")
        self.assertEqual(operations["user_impact"]["level"], "none")
        self.assertEqual(operations["service_issues"]["count"], 0)
        self.assertEqual(operations["capacity"]["status"], "healthy")
        self.assertTrue(any(node["id"] == "service-media" for node in operations["topology"]["nodes"]))

    def test_caddy_failure_marks_likely_user_impact_and_explains_action(self) -> None:
        snapshot = base_snapshot()
        services = snapshot["security"]["services"]
        services[0] = {"name": "caddy", "active": False, "state": "failed", "detail": "exit-code"}
        config = AppConfig()
        with tempfile.TemporaryDirectory() as folder:
            operations = build_operations(snapshot, config, self.make_static(Path(folder)))

        self.assertEqual(operations["overall"]["status"], "unavailable")
        self.assertEqual(operations["user_impact"]["level"], "confirmed")
        caddy = next(row for row in operations["checks"] if row["id"] == "service-caddy")
        self.assertEqual(caddy["status"], "unavailable")
        self.assertTrue(caddy["affects_users"])
        self.assertIn("Caddy", caddy["action"])
        self.assertIn("Public HTTPS", caddy["impact"])

    def test_offline_required_peer_marks_dependency_unavailable(self) -> None:
        snapshot = base_snapshot()
        snapshot["wireguard"][0]["online"] = False
        config = AppConfig(
            topology_services=(
                TopologyService(
                    name="Media",
                    peer_name="Media Node",
                    check_names=("Media public",),
                    path="wireguard",
                ),
            )
        )
        with tempfile.TemporaryDirectory() as folder:
            operations = build_operations(snapshot, config, self.make_static(Path(folder)))

        peer = next(row for row in operations["checks"] if row["id"] == "wireguard-media-node")
        dependency = next(row for row in operations["checks"] if row["id"] == "dependency-media")
        self.assertEqual(peer["status"], "unavailable")
        self.assertTrue(peer["affects_users"])
        self.assertEqual(dependency["status"], "degraded")
        self.assertIn("Media", peer["impact"])

    def test_offline_monitored_tunnel_has_user_impact_without_topology_mapping(self) -> None:
        snapshot = base_snapshot()
        snapshot["wireguard"][0]["online"] = False
        with tempfile.TemporaryDirectory() as folder:
            operations = build_operations(snapshot, AppConfig(), self.make_static(Path(folder)))
        peer = next(row for row in operations["checks"] if row["id"] == "wireguard-media-node")
        self.assertTrue(peer["affects_users"])
        self.assertEqual(operations["overall"]["status"], "unavailable")
        self.assertEqual(operations["user_impact"]["level"], "confirmed")
        self.assertIn("monitored tunnel", peer["impact"])

    def test_visibility_failure_does_not_claim_user_outage(self) -> None:
        snapshot = base_snapshot()
        snapshot["geoip"] = {"city_available": False, "asn_available": False, "files": []}
        config = AppConfig()
        with tempfile.TemporaryDirectory() as folder:
            static = Path(folder) / "missing-static"
            operations = build_operations(snapshot, config, static)

        self.assertEqual(operations["overall"]["status"], "degraded")
        self.assertEqual(operations["user_impact"]["level"], "none")
        visibility = [row for row in operations["checks"] if row["category"] == "Visibility"]
        self.assertTrue(visibility)
        self.assertTrue(all(not row["affects_users"] for row in visibility))

    def test_missing_capacity_signal_is_unknown_not_false_healthy(self) -> None:
        snapshot = base_snapshot()
        del snapshot["system"]["disk_percent"]
        config = AppConfig()
        with tempfile.TemporaryDirectory() as folder:
            operations = build_operations(snapshot, config, self.make_static(Path(folder)))

        disk = next(row for row in operations["checks"] if row["id"] == "capacity-disk")
        self.assertEqual(disk["status"], "unknown")
        self.assertEqual(operations["capacity"]["status"], "unknown")
        self.assertEqual(operations["overall"]["status"], "unknown")
        self.assertEqual(operations["service_issues"]["unknown_count"], 1)
        self.assertIn("lack a signal", operations["service_issues"]["summary"])

    def test_oauth_proxy_is_shown_in_dashboard_dependency_path(self) -> None:
        snapshot = base_snapshot()
        snapshot["security"]["services"].append(
            {"name": "oauth2-proxy", "active": True, "state": "active", "detail": ""}
        )
        config = AppConfig()
        with tempfile.TemporaryDirectory() as folder:
            operations = build_operations(snapshot, config, self.make_static(Path(folder)))

        node_ids = {node["id"] for node in operations["topology"]["nodes"]}
        links = {
            (link["source"], link["target"])
            for link in operations["topology"]["links"]
        }
        self.assertIn("oauth2-proxy", node_ids)
        self.assertIn(("caddy", "oauth2-proxy"), links)
        self.assertIn(("oauth2-proxy", "edgewatch"), links)
        self.assertNotIn(("edgewatch", "wireguard"), links)

    def test_capacity_uses_configured_thresholds(self) -> None:
        snapshot = base_snapshot()
        snapshot["system"]["disk_percent"] = 86.0
        config = AppConfig(disk_warn_percent=85.0)
        with tempfile.TemporaryDirectory() as folder:
            operations = build_operations(snapshot, config, self.make_static(Path(folder)))

        disk = next(row for row in operations["checks"] if row["id"] == "capacity-disk")
        self.assertEqual(disk["status"], "degraded")
        self.assertEqual(operations["capacity"]["status"], "degraded")
        self.assertIn("86.0%", disk["summary"])

    def test_threat_summary_is_separate_from_availability(self) -> None:
        snapshot = base_snapshot()
        snapshot["posture"] = {
            "insights": [
                {"category": "Threat activity", "severity": "high", "score": 10},
                {"category": "Threat activity", "severity": "medium", "score": 6},
            ]
        }
        config = AppConfig()
        with tempfile.TemporaryDirectory() as folder:
            operations = build_operations(snapshot, config, self.make_static(Path(folder)))

        self.assertEqual(operations["threats"]["count"], 2)
        self.assertEqual(operations["threats"]["highest_severity"], "high")
        self.assertEqual(operations["overall"]["status"], "healthy")


if __name__ == "__main__":
    unittest.main()

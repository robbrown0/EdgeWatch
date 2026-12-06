from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from edgewatch.collector import Collector
from edgewatch.config import AppConfig, GeoIPConfig, NotificationConfig, TopologyService
from edgewatch.parsers import NetworkCounters, SocketFlow
from edgewatch.reputation import observations_from_snapshot


class FakeGeoIP:
    def status(self):
        return {"city_available": False, "asn_available": False, "files": []}

    def close(self):
        return None


class ContractCollector(Collector):
    def _security_snapshot(self):
        return {
            "listeners": [],
            "unexpected_listeners": [],
            "services": [
                {"name": "caddy", "active": True, "state": "active"},
                {"name": "wg-quick@wg0", "active": True, "state": "active"},
                {"name": "ssh", "active": True, "state": "active"},
            ],
            "firewall": {"active": True, "status": "active"},
            "ssh": {"failed_total": 0, "successful_total": 1, "top_sources": []},
            "sshd": {
                "available": True,
                "password_authentication": "no",
                "permit_root_login": "no",
                "pubkey_authentication": "yes",
                "max_auth_tries": "3",
                "controls": [],
            },
            "failed_units": [],
            "pending_updates": 0,
            "reboot_required": False,
            "automatic_updates": {"ok": True, "enabled": True, "active": True},
            "apparmor": {"ok": True, "active": True},
            "fail2ban": {"ok": True, "installed": False, "active": False},
            "time_sync": {"ok": True, "synchronized": True},
            "kernel": {"ok": True, "controls": []},
            "service_journal": {"ok": True, "warning_count": 0, "samples": []},
        }

    def _connections(self, listeners, now_epoch):
        return {
            "established": 2,
            "public_peer_count": 1,
            "public_interface_ips": ["203.0.113.10"],
            "public_peers": [
                {
                    "ip": "198.51.100.20",
                    "remote_port": 443,
                    "local_port": 443,
                    "service": "HTTPS",
                    "process": "caddy",
                    "connections": 2,
                    "first_seen": now_epoch,
                    "last_seen": now_epoch,
                    "geo": None,
                    "activity": {
                        "kind": "plex_media",
                        "client_identifier": "client-abc",
                    },
                }
            ],
            "recent_public_peers": [
                {
                    "ip": "198.51.100.20",
                    "connections": 2,
                    "activity": {
                        "kind": "plex_media",
                        "client_identifier": "client-abc",
                    },
                }
            ],
            "top_processes": [{"name": "caddy", "connections": 2}],
            "by_service": [{"name": "HTTPS", "connections": 2}],
        }

    def _wireguard(self, now_epoch):
        return [{"name": "Media Node A", "online": True, "latest_handshake": "just now"}]

    def _plex(self):
        return {
            "active_streams": 1,
            "transcodes": 0,
            "servers": [],
            "sessions": [
                {
                    "client_identifier": "client-abc",
                    "user": "Alex",
                    "user_id": "user-42",
                    "player": "Living Room Roku",
                    "state": "playing",
                }
            ],
        }

    def _url_checks(self):
        return []

    def _linode_firewall(self):
        return {"enabled": False, "configured": False, "ok": True}

    def _dns_alignment(self, public_ips):
        return []


class CollectorContractTests(unittest.TestCase):
    def test_collect_snapshot_and_history_contract(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            config = AppConfig(
                data_dir=root / "data",
                runtime_dir=root / "run",
                primary_interface="eth0",
                sample_interval_seconds=3,
                security_interval_seconds=30,
                maintenance_interval_seconds=900,
                expected_public_hostnames=(),
                geoip=GeoIPConfig(
                    city_database_path=root / "GeoLite2-City.mmdb",
                    asn_database_path=root / "GeoLite2-ASN.mmdb",
                ),
                notifications=NotificationConfig(enabled=False),
                topology_services=(
                    TopologyService(
                        name="Media Node A",
                        eyebrow="MEDIA BACKEND",
                        peer_name="Media Node A",
                        check_names=("Media Node A public",),
                        path="wireguard",
                        link_label="Plex",
                    ),
                ),
            )

            def fake_read_text(path):
                path = str(path)
                values = {
                    "/proc/sys/kernel/random/boot_id": "boot-123\n",
                    "/proc/stat": "cpu  100 0 100 800 0 0 0 0 0 0\n",
                    "/proc/meminfo": "MemTotal: 1000000 kB\nMemAvailable: 750000 kB\n",
                    "/proc/uptime": "3600.00 0.00\n",
                    "/etc/haproxy/haproxy.cfg": "",
                }
                return values[path]

            disk = SimpleNamespace(total=1000, used=250, free=750)
            statvfs = SimpleNamespace(f_files=1000, f_ffree=900)
            counters = NetworkCounters(
                rx_bytes=1_000_000,
                rx_errors=0,
                rx_drops=0,
                tx_bytes=500_000,
                tx_errors=0,
                tx_drops=0,
            )

            with (
                patch("edgewatch.collector._read_text", side_effect=fake_read_text),
                patch("edgewatch.collector._network_counters", return_value=counters),
                patch("edgewatch.collector.shutil.disk_usage", return_value=disk),
                patch("edgewatch.collector.os.statvfs", return_value=statvfs),
                patch("edgewatch.collector.os.getloadavg", return_value=(0.1, 0.2, 0.3)),
                patch("edgewatch.collector.platform.node", return_value="linoleum"),
                patch("edgewatch.collector.platform.release", return_value="6.8.0"),
                patch("edgewatch.collector.platform.platform", return_value="Ubuntu-24.04"),
            ):
                collector = ContractCollector(config, geoip_resolver=FakeGeoIP())
                snapshot, sample = collector.collect()

            self.assertEqual(snapshot["version"], "0.6.1")
            self.assertEqual(snapshot["system"]["hostname"], "linoleum")
            self.assertEqual(snapshot["network"]["interface"], "eth0")
            self.assertEqual(snapshot["network"]["connections"]["established"], 2)
            self.assertEqual(snapshot["plex"]["active_streams"], 1)
            profile = snapshot["network"]["connections"]["public_peers"][0]["connection_profile"]
            self.assertEqual(profile["confidence"], "confirmed")
            self.assertEqual(profile["account_name"], "Alex")
            self.assertIn("coverage", snapshot["posture"])
            self.assertEqual(snapshot["topology"]["services"][0]["name"], "Media Node A")
            self.assertEqual(snapshot["topology"]["services"][0]["path"], "wireguard")
            self.assertEqual(sample["interface"], "eth0")
            self.assertEqual(sample["plex_streams"], 1)
            self.assertEqual(sample["public_peers"], 1)
            self.assertIsInstance(sample["risk_score"], int)

    def test_missing_or_unreadable_optional_haproxy_config_is_not_fatal(self):
        collector = object.__new__(Collector)
        for error in (FileNotFoundError(), PermissionError()):
            with self.subTest(error=type(error).__name__), patch("edgewatch.collector._read_text", side_effect=error):
                self.assertEqual(collector._tcp_proxy_paths(), [])

    def test_failed_listener_scan_keeps_socket_direction_unknown(self):
        collector = object.__new__(Collector)
        collector.config = SimpleNamespace(
            allowed_public_tcp_ports=(),
            allowed_public_udp_ports=(),
            peer_aliases=(),
            flow_recent_seconds=180,
        )
        collector.command_runner = lambda _args, _timeout: (1, "", "listener scan failed")
        collector.service_port_names = {443: "HTTPS"}
        collector.geoip = SimpleNamespace(lookup=lambda _ip: {})
        collector.connection_first_seen = {}
        collector.connection_last_seen = {}
        collector.recent_public_peers = {}
        collector.enforcement_events = []
        collector.scan_findings = []
        collector.arrify_activity = {}
        collector.last_caddy_activity = {}
        collector.last_caddy_activity_at = 0.0
        collector._caddy_activity = lambda _now: {}
        collector._public_interface_ips = lambda: []
        collector._protection_state = lambda _activities, _now: ([], {"active_blocks": [], "blocks": [], "audit": [], "available": True})

        listeners, unexpected = collector._listeners()
        self.assertEqual(listeners, [])
        self.assertEqual(unexpected, [])
        self.assertFalse(collector.listener_scan_available)

        flow = SocketFlow(
            local_host="203.0.113.10",
            local_port=40123,
            remote_host="8.8.8.8",
            remote_port=443,
            process="python",
            protocol="tcp",
        )
        with patch("edgewatch.collector.parse_ss_connections", return_value=[flow]):
            connections = collector._connections([], 1770000000)

        peer = connections["public_peers"][0]
        self.assertEqual(peer["direction"], "unknown")
        self.assertEqual(peer["unknown"], 1)
        self.assertEqual(peer["connection_samples"][0]["direction"], "unknown")
        observations = observations_from_snapshot(
            {"ts": 1770000000, "network": {"connections": connections}}
        )
        self.assertEqual(len(observations), 1)
        self.assertEqual(observations[0].direction, "unknown")
        self.assertFalse(observations[0].eligibility()[1])

    def test_protection_storage_failure_does_not_abort_collection_cycle(self):
        class BrokenProtection:
            def process_activities(self, _activities, _now, *, block_callback=None):
                _ = block_callback
                raise sqlite3.IntegrityError("simulated protection history conflict")

            def status(self, _now):
                raise AssertionError("status should not run after process failure")

        collector = object.__new__(Collector)
        collector.protection = BrokenProtection()
        collector.protection_blocker = lambda _request: {}
        collector.protection_available = True
        collector.protection_error = ""

        actions, status = collector._protection_state([], 1234)

        self.assertEqual(actions, [])
        self.assertFalse(status["available"])
        self.assertIn("simulated protection history conflict", status["error"])
        self.assertTrue(collector.protection_available)



if __name__ == "__main__":
    unittest.main()

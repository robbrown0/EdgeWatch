from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from edgewatch.collector import Collector
from edgewatch.config import AppConfig, CaddyActivitySource


class FakeGeoIP:
    def lookup(self, _ip: str) -> dict[str, object]:
        return {"located": False}

    def status(self) -> dict[str, object]:
        return {"city_available": False, "asn_available": False, "files": []}

    def close(self) -> None:
        return None


class CollectorThreatIntegration056Tests(unittest.TestCase):
    def test_collector_wires_threat_context_into_connections_and_posture(self) -> None:
        root = Path(__file__).resolve().parents[1]
        source = (root / "edgewatch" / "collector.py").read_text(encoding="utf-8")
        self.assertIn("assess_http_activity(activity)", source)
        self.assertIn("merge_threat_assessments", source)
        self.assertIn("recent_threat_findings = threat_findings", source)
        self.assertIn('"threat_findings": recent_threat_findings', source)
        self.assertIn('"Threat activity"', source)
        self.assertIn('"version": __version__', source)

    def test_sanitized_caddy_probe_reaches_peer_and_risk_finding(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            log_path = Path(folder) / "edge.log"
            log_path.write_text(
                json.dumps(
                    {
                        "ts": 1_000,
                        "request": {
                            "client_ip": "8.8.8.8",
                            "host": "monitor.example.com",
                            "method": "GET",
                            "uri": "/.env?token=must-not-leak",
                            "headers": {"User-Agent": ["curl/8.0"]},
                        },
                        "status": 404,
                    }
                )
                + "\n",
                encoding="utf-8",
            )

            def runner(args: list[str], _timeout: float) -> tuple[int, str, str]:
                if args[:2] == ["ss", "-H"]:
                    return (
                        0,
                        '0 0 1.2.3.4:443 8.8.8.8:50000 users:(("caddy",pid=10,fd=5))',
                        "",
                    )
                if args[:3] == ["ip", "-j", "address"]:
                    return 0, json.dumps([{"addr_info": [{"local": "1.2.3.4"}]}]), ""
                return 0, "", ""

            config = AppConfig(
                caddy_activity_sources=(
                    CaddyActivitySource(
                        name="Dashboard",
                        log_path=log_path,
                        hosts=("monitor.example.com",),
                        kind="edgewatch",
                        label="EdgeWatch dashboard",
                    ),
                ),
            )
            collector = Collector(
                config,
                command_runner=runner,
                geoip_resolver=FakeGeoIP(),
            )
            result = collector._connections(
                [{"protocol": "tcp", "port": 443, "public_bind": True}],
                1_005,
            )

            peer = result["public_peers"][0]
            threat = peer["activity"]["threat"]
            self.assertEqual(threat["category"], "Secret discovery")
            self.assertEqual(threat["observed"]["ip"], "8.8.8.8")
            self.assertEqual(threat["observed"]["path"], "/.env")
            self.assertNotIn("must-not-leak", str(result))
            self.assertEqual(result["threat_findings"][0]["category"], "Secret discovery")
            self.assertGreaterEqual(result["threat_findings"][0]["score"], 10)


if __name__ == "__main__":
    unittest.main()

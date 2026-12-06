#!/usr/bin/env python3
"""Chromium acceptance checks for EdgeWatch 0.6.1 R9.

The compact ChatGPT baseline intentionally omits the offline PMTiles payload and
MapLibre vendor bundle. This test serves the actual R9 dashboard HTML, CSS, and
application JavaScript while substituting a deterministic MapLibre-compatible
browser test double. The test verifies the DOM, renderer ownership, repeated
refresh behavior, mode persistence, connection-card ownership, camera stability,
and responsive Streaming Activity layout.
"""

from __future__ import annotations

import argparse
import json
import mimetypes
import re
import threading
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
STATIC_ROOT = ROOT / "edgewatch" / "static"

VERSION = "0.6.1"
REVISION = "R9"
BUILD = "0.6.1 R9"
ASSET_CACHE_KEY = "0.6.1-r9"


MAPLIBRE_MOCK = r'''"use strict";
(() => {
  class MockSource {
    constructor(definition) {
      this.definition = definition;
      this.data = definition.data || { type: "FeatureCollection", features: [] };
      this.setDataCalls = 0;
    }
    setData(data) {
      this.data = JSON.parse(JSON.stringify(data));
      this.setDataCalls += 1;
      return undefined;
    }
    getClusterExpansionZoom(_clusterId, callback) {
      if (callback) callback(null, 8);
      return Promise.resolve(8);
    }
    getClusterLeaves(_clusterId, _limit, _offset, callback) {
      const leaves = (this.data.features || []).slice(0, 20);
      if (callback) callback(null, leaves);
      return Promise.resolve(leaves);
    }
  }

  class MockBounds {
    constructor() { this.coordinates = []; }
    extend(coordinate) { this.coordinates.push([...coordinate]); return this; }
    contains() { return true; }
  }

  class MockMap {
    constructor(options) {
      this.options = options;
      this.sources = new Map(Object.entries(options.style.sources).map(
        ([id, definition]) => [id, new MockSource(definition)]
      ));
      this.layers = options.style.layers.map((layer) => JSON.parse(JSON.stringify(layer)));
      this.handlers = [];
      this.controls = [];
      this.fitBoundsCalls = [];
      this.easeToCalls = [];
      this.resizeCalls = 0;
      this.removed = false;
      this._canvas = document.createElement("canvas");
      this._canvas.className = "maplibregl-canvas edgewatch-mock-map-canvas";
      this._canvas.setAttribute("aria-hidden", "true");
      this._canvas.style.width = "100%";
      this._canvas.style.height = "100%";
      options.container.appendChild(this._canvas);
      window.__edgewatchMockMaps.push(this);
    }
    addControl(control) {
      this.controls.push(control);
      const node = control.onAdd?.(this);
      if (node instanceof Element) this.options.container.appendChild(node);
    }
    once(eventName, callback) {
      if (eventName === "load") setTimeout(callback, 0);
    }
    on(...args) { this.handlers.push(args); }
    getSource(id) { return this.sources.get(id); }
    queryRenderedFeatures() {
      return this.sources.get("edgewatch-peers")?.data?.features || [];
    }
    getBounds() { return new MockBounds(); }
    getCanvas() { return this._canvas; }
    getMaxZoom() { return 13; }
    getZoom() { return 4; }
    resize() { this.resizeCalls += 1; }
    fitBounds(bounds, options) {
      this.fitBoundsCalls.push({ coordinates: bounds.coordinates, options });
    }
    easeTo(options) { this.easeToCalls.push({ ...options }); }
    remove() { this.removed = true; this._canvas.remove(); }
  }

  window.__edgewatchMockMaps = [];
  window.maplibregl = {
    version: "acceptance-mock-1",
    Map: MockMap,
    LngLatBounds: MockBounds,
    NavigationControl: class {},
    AttributionControl: class {},
    addProtocol() {},
    removeProtocol() {},
    setWorkerUrl() {},
  };
})();
'''

PMTILES_MOCK = r'''"use strict";
window.pmtiles = {
  Protocol: class {
    constructor() { this.tile = () => undefined; }
  },
};
'''

BASEMAPS_MOCK = r'''"use strict";
window.basemaps = {
  namedFlavor() { return {}; },
  layers() { return [{ id: "base-background", type: "background", paint: {} }]; },
};
'''


def snapshot_payload() -> dict[str, Any]:
    return {
        "generated_at": "2026-07-16T16:00:00Z",
        "display_timezone": "UTC",
        "posture": {
            "risk_score": 12,
            "risk_level": "low",
            "headline": "Edge looks normal",
            "detail": "No active high-confidence findings.",
            "active_findings": 0,
            "insights": [],
        },
        "system": {
            "cpu_percent": 16.2,
            "memory_percent": 41.5,
            "disk_percent": 32.0,
            "inode_percent": 7.0,
            "load1": 0.18,
            "uptime_seconds": 86400,
            "hostname": "edgewatch-test.invalid",
        },
        "network": {
            "interface": "eth0",
            "rx_rate_bps": 750_000,
            "tx_rate_bps": 400_000,
            "monthly_tx_bytes": 2_000_000_000,
            "monthly_transfer_limit_bytes": 2_000_000_000_000,
            "monthly_egress_percent": 0.1,
            "connections": {
                "established": 8,
                "flow_recent_seconds": 60,
                "public_connection_count": 5,
                "unique_public_peer_count": 2,
                "public_peer_count": 2,
                "internal_connection_count": 2,
                "local_connection_count": 1,
                "admin_connection_count": 0,
                "service_connection_count": 2,
                "review_connection_count": 1,
                "origin": {
                    "ip": "192.0.2.10",
                    "located": True,
                    "longitude": -74.0,
                    "latitude": 40.7,
                    "city": "Documentation City",
                    "region": "New York",
                    "country": "United States",
                },
                "public_peers": [
                    {
                        "ip": "198.51.100.10",
                        "connectionId": "conn_1985110010",
                        "connection_id": "conn_1985110010",
                        "display_name": "Living Room TV",
                        "name": "Living Room TV",
                        "connections": 2,
                        "direction": "inbound",
                        "active": True,
                        "located": True,
                        "accuracy_radius_km": 5,
                        "longitude": -84.8,
                        "latitude": 38.2,
                        "city": "Documentation City",
                        "region": "Kentucky",
                        "country": "United States",
                        "first_seen": 1_720_000_000,
                        "last_seen": 1_720_000_100,
                        "services": [{"name": "Plex"}],
                        "processes": [{"name": "caddy"}],
                        "activity": {"kind": "plex_media"},
                    },
                    {
                        "ip": "203.0.113.20",
                        "connectionId": "conn_203011320",
                        "connection_id": "conn_203011320",
                        "display_name": "Remote Browser",
                        "name": "Remote Browser",
                        "connections": 3,
                        "direction": "outbound",
                        "active": True,
                        "located": True,
                        "accuracy_radius_km": 25,
                        "longitude": -118.2,
                        "latitude": 34.0,
                        "city": "Documentation City",
                        "region": "California",
                        "country": "United States",
                        "first_seen": 1_720_000_000,
                        "last_seen": 1_720_000_100,
                        "services": [{"name": "HTTPS"}],
                        "processes": [{"name": "caddy"}],
                    },
                ],
                "recent_public_peers": [],
                "internal_peers": [],
                "top_processes": [],
                "by_service": [],
            },
        },
        "plex": {
            "active_streams": 1,
            "direct_play": 1,
            "direct_stream": 0,
            "transcodes": 0,
            "bandwidth_mbps": 8.4,
            "estimated_bandwidth_mbps": 8.4,
            "servers": [{"name": "Media Node", "online": True}],
            "sessions": [
                {
                    "session_id": "session-doc-1",
                    "user": "Viewer",
                    "player": "Living Room TV",
                    "state": "playing",
                    "title": "Example Movie",
                    "grandparent_title": "",
                    "type": "movie",
                    "decision": "directplay",
                    "video_decision": "directplay",
                    "audio_decision": "directplay",
                    "bandwidth_mbps": 8.4,
                    "bitrate_kbps": 8400,
                    "remote": True,
                    "location": "wan",
                    "address": "198.51.100.10",
                    "progress_percent": 42,
                }
            ],
        },
        "security": {
            "services": [
                {"name": "edgewatch-web", "active": True, "state": "active"},
                {"name": "edgewatch-agent", "active": True, "state": "active"},
            ],
            "firewall": {"active": True, "detail": "Documentation policy"},
            "sshd": {
                "available": True,
                "password_authentication": "no",
                "permit_root_login": "no",
            },
            "apparmor": {"active": True, "profiles": 12},
            "automatic_updates": {"ok": True},
            "pending_updates": 0,
            "time_sync": {"synchronized": True},
            "service_journal": {"warning_count": 0},
            "fail2ban": {"installed": False, "active": False, "jails": []},
            "failed_units": [],
            "kernel": {"ok": True},
            "ssh": {"failed": 0, "accepted": 1, "top_failed_sources": []},
            "listeners": [],
        },
        "ssh": {"failed": 0, "accepted": 1, "top_failed_sources": []},
        "listeners": [],
        "wireguard": [
            {"name": "Media Node", "online": True, "latest_handshake": "just now"}
        ],
        "url_checks": [],
        "linode_firewall": {"enabled": False, "configured": False, "ok": True},
        "geoip": {"city_available": True},
        "notifications": {"enabled": False, "configured": False},
        "topology": {"services": []},
        "events": [],
        "acknowledged_findings": [],
    }


def viewer_connections() -> list[dict[str, Any]]:
    return [
        {
            "model_version": "edgewatch.connection.v1",
            "connection_id": "conn_1985110010",
            "ip": "2603:1037:1:8::3",
            "address_family": "IPv6",
            "display_name": "Microsoft identity platform",
            "hostname": "login.microsoftonline.com",
            "hostname_candidates": ["login.microsoftonline.com"],
            "activity_type": "network",
            "activity_label": "Authentication traffic",
            "activity_summary": "Likely OAuth or OIDC authentication traffic",
            "activity_classification": "Likely OAuth or OIDC authentication traffic",
            "service": "HTTPS",
            "remote_service": "HTTPS",
            "services": ["HTTPS"],
            "provider": "Microsoft Corporation",
            "asn": 8075,
            "service_family": "Microsoft identity platform",
            "classification_confidence": "High",
            "classification_evidence": [
                "Destination matched a current configured Microsoft identity hostname DNS answer",
                "Remote port matched HTTPS",
            ],
            "origin_type": "local_process",
            "origin_confidence": "High",
            "origin_evidence": [
                "Socket ownership maps to a process running on the EdgeWatch node",
                "Socket cgroup mapped to oauth2-proxy.service",
            ],
            "origin_device": {},
            "processes": ["oauth2-proxy"],
            "process_details": {
                "name": "oauth2-proxy", "pid": 548963, "uid": 995,
                "username": "oauth2-proxy", "executable": "oauth2-proxy",
                "cgroup": "/system.slice/oauth2-proxy.service",
                "systemd_unit": "oauth2-proxy.service", "socket_inode": 3683589,
                "file_descriptor": 9, "network_namespace": "netns:4026531840",
            },
            "systemd_units": ["oauth2-proxy.service"],
            "local_endpoint": {"address": "2600:3c03::2000:ff:fe86:fff6", "port": 52194},
            "remote_endpoint": {"address": "2603:1037:1:8::3", "port": 443},
            "local_addresses": ["2600:3c03::2000:ff:fe86:fff6"],
            "local_ports": [52194], "remote_addresses": ["2603:1037:1:8::3"], "remote_ports": [443],
            "location": "Remote infrastructure: Virginia, United States",
            "remote_infrastructure_location": {"label": "Virginia, United States", "latitude": 37.5, "longitude": -78.7, "accuracy_radius_km": 25},
            "client_location": {},
            "active": True, "first_seen": 1_720_000_000, "last_seen": 1_720_000_100,
            "first_observed": 1_720_000_000, "last_observed": 1_720_000_100, "duration_seconds": 100,
            "active_connection_count": 2, "active_flow_count": 2, "historical_flow_count": 2,
            "observation_count": 8, "sample_count": 8,
            "connection_direction": "outbound", "direction_label": "Outbound from the EdgeWatch node",
            "direction_confidence": "High", "direction_evidence": ["Local endpoint address belongs to the EdgeWatch node"],
            "direction": {"key": "outbound", "label": "Outbound"},
            "trust_state": "known", "trust_label": "Known", "protection_state": "none",
            "protection_label": "Not blocked", "local_protection_category": "None",
            "display_state": {"key": "known", "label": "Known service context"},
            "reputation_indicator": {"key": "no_material_evidence", "label": "No material evidence", "detail": "No material cached reputation evidence is available."},
            "attribution_failure_reason": "", "telemetry_source": "host_socket",
        },
        {
            "model_version": "edgewatch.connection.v1",
            "connection_id": "conn_203011320",
            "ip": "203.0.113.20", "address_family": "IPv4", "display_name": "Remote cloud service",
            "hostname": "service.example.invalid", "activity_type": "network", "activity_label": "Network activity",
            "activity_summary": "HTTPS activity", "activity_classification": "HTTPS request to identified infrastructure",
            "service": "HTTPS", "remote_service": "HTTPS", "services": ["HTTPS"],
            "provider": "Example Cloud", "asn": 64500, "service_family": "Example service",
            "classification_confidence": "Medium", "classification_evidence": ["Remote port matched HTTPS"],
            "origin_type": "forwarded_client", "origin_confidence": "Confirmed",
            "origin_evidence": ["Original conntrack source is not an address assigned to EdgeWatch", "WireGuard peer configuration matched the original source address"],
            "origin_device": {"canonical_name": "internal-device-a-with-a-long-display-name", "address": "10.7.0.2", "identity_source": "wireguard_peer", "identity_confidence": "Confirmed", "identity_evidence": ["WireGuard allowed IP matched 10.7.0.2"]},
            "devices": [{"canonical_name": "internal-device-a-with-a-long-display-name", "address": "10.7.0.2", "identity_confidence": "Confirmed"}],
            "processes": [], "process_details": {}, "systemd_units": [], "containers": [],
            "original_source": {"address": "10.7.0.2", "port": 51500},
            "original_destination": {"address": "203.0.113.20", "port": 443},
            "translated_source": {"address": "198.51.100.20", "port": 61000},
            "translated_destination": {"address": "203.0.113.20", "port": 443},
            "local_endpoint": {"address": "10.7.0.2", "port": 51500},
            "remote_endpoint": {"address": "203.0.113.20", "port": 443},
            "local_addresses": ["10.7.0.2"], "local_ports": [51500], "remote_addresses": ["203.0.113.20"], "remote_ports": [443],
            "ingress_interface": "wg0", "egress_interface": "eth0", "tunnel_or_vpn_peer": "internal-device-a",
            "location": "Remote infrastructure: California, United States",
            "remote_infrastructure_location": {"label": "California, United States", "latitude": 37.2, "longitude": -119.7, "accuracy_radius_km": 5},
            "client_location": {}, "active": True, "first_seen": 1_720_000_000, "last_seen": 1_720_000_100,
            "first_observed": 1_720_000_000, "last_observed": 1_720_000_100, "duration_seconds": 100,
            "active_connection_count": 3, "active_flow_count": 3, "historical_flow_count": 4,
            "observation_count": 5, "sample_count": 5,
            "connection_direction": "outbound", "direction_label": "Outbound from internal device through EdgeWatch",
            "direction_confidence": "High", "direction_evidence": ["Conntrack original and reply tuples identify routed outbound traffic"],
            "direction": {"key": "outbound", "label": "Outbound"},
            "trust_state": "review", "trust_label": "Review", "protection_state": "observed",
            "protection_label": "Observed", "local_protection_category": "Review",
            "display_state": {"key": "review", "label": "Review recommended"},
            "reputation_indicator": {"key": "unavailable", "label": "Reputation unavailable", "detail": "No provider result is cached."},
            "attribution_failure_reason": "", "telemetry_source": "conntrack",
            "application_process_limitation": "Unavailable because the process runs on another device",
        },
    ]


def viewer_summary_payload() -> dict[str, Any]:
    rows = viewer_connections()
    return {
        "connection_count": len(rows),
        "active_connection_count": sum(item["active_connection_count"] for item in rows),
        "connections": rows,
        "edge_protection": {
            "status": "Protected", "mode": "enforce", "active_blocks": 0,
            "blocks_last_24_hours": 0, "reputation_assisted_blocks": 0,
            "recent_significant_decisions": 0, "last_protection_event": None,
            "reputation_health": {"status": "healthy", "label": "Healthy", "summary": "Configured reputation providers are available."},
        },
        "recent_protection_activity": {"items": [], "next_cursor": None},
    }


def viewer_detail_payload(connection_id: str) -> dict[str, Any]:
    row = next((item for item in viewer_connections() if item["connection_id"] == connection_id), viewer_connections()[0])
    flow = {
        "flow_id": "flow_" + ("a" * 32 if connection_id.endswith("10") else "b" * 32),
        "origin_type": row["origin_type"], "direction": row["direction_label"], "protocol": "tcp",
        "local_endpoint": row.get("local_endpoint"), "remote_endpoint": row.get("remote_endpoint"),
        "original_source": row.get("original_source"), "original_destination": row.get("original_destination"),
        "translated_source": row.get("translated_source"), "translated_destination": row.get("translated_destination"),
        "process_details": row.get("process_details", {}), "systemd_units": row.get("systemd_units", []),
        "origin_device": row.get("origin_device", {}), "devices": row.get("devices", []),
        "containers": row.get("containers", []), "ingress_interface": row.get("ingress_interface", ""),
        "egress_interface": row.get("egress_interface", ""), "tunnel_or_vpn_peer": row.get("tunnel_or_vpn_peer", ""),
        "telemetry_source": row.get("telemetry_source", ""), "first_observed": row["first_observed"],
        "last_observed": row["last_observed"], "duration_seconds": row["duration_seconds"],
        "sample_count": row["sample_count"], "active": True, "attribution_failure_reason": row.get("attribution_failure_reason", ""),
    }
    detail = {
        **row, "flows": [flow], "sanitized_reason": "No active local enforcement reason.",
        "reputation_score": None, "reputation_risk": None, "reputation_verdict": "Unavailable",
        "reputation_summary": "No cached provider result.", "provider_summary": [],
        "decision_mode": "enforce", "decision_result": "No action", "combined_risk": None,
        "combined_confidence": None, "reputation_affected_decision": False,
        "current_block_status": "inactive", "block_expiration": None,
        "allow_exception": {"active": False, "temporary": False, "expires_at": None},
        "recent_significant_activity": [],
    }
    return {"connection": detail}


@dataclass
class AcceptanceState:
    snapshot_requests: int = 0


class AcceptanceHandler(BaseHTTPRequestHandler):
    server_version = "EdgeWatchAcceptance/1"

    def log_message(self, _format: str, *_args: object) -> None:
        return

    @property
    def state(self) -> AcceptanceState:
        return self.server.state  # type: ignore[attr-defined]

    def send_bytes(self, payload: bytes, content_type: str, status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def send_json(self, payload: Any, status: int = 200) -> None:
        self.send_bytes(
            json.dumps(payload, separators=(",", ":")).encode("utf-8"),
            "application/json; charset=utf-8",
            status,
        )

    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/api/v1/monitor-users/heartbeat":
            self.send_json({"ok": True})
            return
        self.send_json({"ok": True})

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/":
            html = (STATIC_ROOT / "index.html").read_text(encoding="utf-8")
            html = (
                html.replace("__EDGEWATCH_VERSION__", VERSION)
                .replace("__EDGEWATCH_REVISION__", REVISION)
                .replace("__EDGEWATCH_BUILD__", BUILD)
                .replace("__EDGEWATCH_ASSET_CACHE_KEY__", ASSET_CACHE_KEY)
            )
            self.send_bytes(html.encode("utf-8"), "text/html; charset=utf-8")
            return
        if path == "/favicon.svg":
            self.send_bytes(b"<svg xmlns='http://www.w3.org/2000/svg'/>", "image/svg+xml")
            return
        if path == "/oauth2/userinfo":
            self.send_json(
                {
                    "email": "viewer@example.invalid",
                    "name": "Acceptance Viewer",
                    "preferred_username": "viewer@example.invalid",
                    "groups": ["EdgeWatch.Viewer"],
                }
            )
            return
        if path == "/healthz":
            self.send_json(
                {
                    "status": "ok",
                    "version": VERSION,
                    "revision": REVISION,
                    "build": BUILD,
                    "asset_cache_key": ASSET_CACHE_KEY,
                }
            )
            return
        if path == "/api/v1/identity":
            self.send_json(
                {
                    "role": "EdgeWatch.Viewer",
                    "is_admin": False,
                    "provider": "Microsoft Entra ID",
                    "application_name": "EdgeWatch",
                    "access_label": "Assigned enterprise application user",
                }
            )
            return
        if path == "/api/v1/snapshot":
            self.state.snapshot_requests += 1
            payload = snapshot_payload()
            payload["generated_at"] = f"2026-07-16T16:00:{self.state.snapshot_requests % 60:02d}Z"
            self.send_json(payload)
            return
        if path == "/api/v1/history":
            self.send_json(
                {
                    "points": [
                        {"ts": 1_720_000_000, "rx_bps": 600_000, "tx_bps": 300_000},
                        {"ts": 1_720_000_005, "rx_bps": 750_000, "tx_bps": 400_000},
                    ]
                }
            )
            return
        if path == "/api/v1/live":
            self.send_bytes(b"", "text/event-stream", HTTPStatus.NO_CONTENT)
            return
        if path == "/api/v1/map/status":
            self.send_json({"ready": True, "archive_url": "/static/maps/edgewatch.pmtiles"})
            return
        if path == "/api/v1/viewer/summary":
            self.send_json(viewer_summary_payload())
            return
        if path.startswith("/api/v1/viewer/connections/"):
            self.send_json(viewer_detail_payload(path.rsplit("/", 1)[-1]))
            return
        if path == "/api/v1/viewer/protection/activity":
            self.send_json({"items": [], "next_cursor": None})
            return
        if path == "/api/v1/monitor-users":
            self.send_json({"users": [], "active_users": []})
            return

        if path == "/static/vendor/maplibre-gl-csp.js":
            self.send_bytes(MAPLIBRE_MOCK.encode("utf-8"), "text/javascript; charset=utf-8")
            return
        if path == "/static/vendor/pmtiles.js":
            self.send_bytes(PMTILES_MOCK.encode("utf-8"), "text/javascript; charset=utf-8")
            return
        if path == "/static/vendor/basemaps.js":
            self.send_bytes(BASEMAPS_MOCK.encode("utf-8"), "text/javascript; charset=utf-8")
            return
        if path == "/static/vendor/maplibre-gl.css":
            self.send_bytes(b"", "text/css; charset=utf-8")
            return
        if path == "/static/vendor/maplibre-gl-csp-worker.js":
            self.send_bytes(b"", "text/javascript; charset=utf-8")
            return

        if path.startswith("/static/"):
            relative = Path(path.removeprefix("/static/"))
            candidate = (STATIC_ROOT / relative).resolve()
            try:
                candidate.relative_to(STATIC_ROOT.resolve())
            except ValueError:
                self.send_error(HTTPStatus.NOT_FOUND)
                return
            if not candidate.is_file():
                self.send_error(HTTPStatus.NOT_FOUND)
                return
            content_type = mimetypes.guess_type(candidate.name)[0] or "application/octet-stream"
            self.send_bytes(candidate.read_bytes(), content_type)
            return

        self.send_error(HTTPStatus.NOT_FOUND)


class AcceptanceServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), AcceptanceHandler)
        self.state = AcceptanceState()


class RunningServer:
    def __init__(self) -> None:
        self.server = AcceptanceServer()
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> RunningServer:
        self.thread.start()
        return self

    def __exit__(self, *_args: object) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    @property
    def url(self) -> str:
        host, port = self.server.server_address
        return f"http://{host}:{port}"


def fetch_mock_script() -> str:
    snapshot = json.dumps(snapshot_payload(), separators=(",", ":"))
    summary = json.dumps(viewer_summary_payload(), separators=(",", ":"))
    details = json.dumps(
        {item["connection_id"]: viewer_detail_payload(item["connection_id"]) for item in viewer_connections()},
        separators=(",", ":"),
    )
    history = json.dumps(
        {
            "points": [
                {"ts": 1_720_000_000, "rx_bps": 600_000, "tx_bps": 300_000},
                {"ts": 1_720_000_005, "rx_bps": 750_000, "tx_bps": 400_000},
            ]
        },
        separators=(",", ":"),
    )
    identity = json.dumps(
        {
            "role": "EdgeWatch.Viewer",
            "is_admin": False,
            "provider": "Microsoft Entra ID",
            "application_name": "EdgeWatch",
            "access_label": "Assigned enterprise application user",
        },
        separators=(",", ":"),
    )
    userinfo = json.dumps(
        {
            "email": "viewer@example.invalid",
            "name": "Acceptance Viewer",
            "preferred_username": "viewer@example.invalid",
            "groups": ["EdgeWatch.Viewer"],
        },
        separators=(",", ":"),
    )
    health = json.dumps(
        {
            "status": "ok",
            "version": VERSION,
            "revision": REVISION,
            "build": BUILD,
            "asset_cache_key": ASSET_CACHE_KEY,
        },
        separators=(",", ":"),
    )
    template = r'''"use strict";
window.__acceptance = {
  snapshotRequests: 0,
  snapshot: __SNAPSHOT__,
  viewerSummary: __SUMMARY__,
  viewerDetails: __DETAILS__,
};
window.fetch = async (input, options = {}) => {
  const raw = typeof input === "string" ? input : String(input?.url || input);
  const url = new URL(raw, "https://edgewatch.example.invalid/");
  const path = url.pathname;
  const jsonResponse = (payload, status = 200) => new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json" },
  });
  if (path === "/oauth2/userinfo") return jsonResponse(__USERINFO__);
  if (path === "/healthz") return jsonResponse(__HEALTH__);
  if (path === "/api/v1/identity") return jsonResponse(__IDENTITY__);
  if (path === "/api/v1/snapshot") {
    window.__acceptance.snapshotRequests += 1;
    const payload = structuredClone(window.__acceptance.snapshot);
    const seconds = String(window.__acceptance.snapshotRequests % 60).padStart(2, "0");
    payload.generated_at = "2026-07-16T16:00:" + seconds + "Z";
    return jsonResponse(payload);
  }
  if (path === "/api/v1/history") return jsonResponse(__HISTORY__);
  if (path === "/api/v1/map/status") return jsonResponse({ ready: true, archive_url: "/static/maps/edgewatch.pmtiles" });
  if (path === "/api/v1/viewer/summary") return jsonResponse(window.__acceptance.viewerSummary);
  if (path.startsWith("/api/v1/viewer/connections/")) {
    const id = decodeURIComponent(path.split("/").pop());
    return jsonResponse(window.__acceptance.viewerDetails[id] || Object.values(window.__acceptance.viewerDetails)[0]);
  }
  if (path === "/api/v1/viewer/protection/activity") return jsonResponse({ items: [], next_cursor: null });
  if (path === "/api/v1/monitor-users") return jsonResponse({ users: [], active_users: [] });
  if (path === "/api/v1/monitor-users/heartbeat") return jsonResponse({ ok: true });
  return jsonResponse({ error: "Unhandled acceptance endpoint " + path }, 404);
};
window.EventSource = class AcceptanceEventSource {
  constructor(url) { this.url = url; this.readyState = 1; this.listeners = new Map(); }
  addEventListener(name, callback) { this.listeners.set(name, callback); }
  close() { this.readyState = 2; }
};
'''
    return (
        template.replace("__SNAPSHOT__", snapshot)
        .replace("__SUMMARY__", summary)
        .replace("__DETAILS__", details)
        .replace("__USERINFO__", userinfo)
        .replace("__HEALTH__", health)
        .replace("__IDENTITY__", identity)
        .replace("__HISTORY__", history)
    )


def inline_document() -> str:
    html = (STATIC_ROOT / "index.html").read_text(encoding="utf-8")
    html = (
        html.replace("__EDGEWATCH_VERSION__", VERSION)
        .replace("__EDGEWATCH_REVISION__", REVISION)
        .replace("__EDGEWATCH_BUILD__", BUILD)
        .replace("__EDGEWATCH_ASSET_CACHE_KEY__", ASSET_CACHE_KEY)
    )
    html = html.replace(
        '<link rel="icon" href="/favicon.svg" type="image/svg+xml">',
        '<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns=%22http://www.w3.org/2000/svg%22/%3E" type="image/svg+xml">',
    )
    html = html.replace(
        'href="/static/world-map.svg"',
        'href="data:image/svg+xml,%3Csvg xmlns=%22http://www.w3.org/2000/svg%22 viewBox=%220 0 1000 500%22/%3E"',
    )
    prelude = fetch_mock_script().replace("</script>", "<\\/script>")
    html = html.replace(
        "<head>",
        '<head>\n  <base href="https://edgewatch.example.invalid/">\n  <script>' + prelude + "</script>",
        1,
    )

    def stylesheet(match: re.Match[str]) -> str:
        url = match.group(1)
        path = url.split("?", 1)[0]
        if path == "/static/vendor/maplibre-gl.css":
            source = ""
        else:
            source = (STATIC_ROOT / path.removeprefix("/static/")).read_text(encoding="utf-8")
        return f'<style data-inline-source="{path}">\n{source}\n</style>'

    html = re.sub(
        r'<link rel="stylesheet" href="([^"]+)">',
        stylesheet,
        html,
    )

    def script(match: re.Match[str]) -> str:
        url = match.group(1)
        path = url.split("?", 1)[0]
        if path == "/static/vendor/maplibre-gl-csp.js":
            source = MAPLIBRE_MOCK
        elif path == "/static/vendor/pmtiles.js":
            source = PMTILES_MOCK
        elif path == "/static/vendor/basemaps.js":
            source = BASEMAPS_MOCK
        else:
            source = (STATIC_ROOT / path.removeprefix("/static/")).read_text(encoding="utf-8")
        source = source.replace("</script>", "<\\/script>")
        return f'<script data-inline-source="{path}">\n{source}\n</script>'

    html = re.sub(
        r'<script src="([^"]+)" defer></script>',
        script,
        html,
    )
    return html

def assert_true(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def map_diagnostics(page: Any) -> dict[str, Any]:
    return page.evaluate(
        """
        () => {
          const map = window.__edgewatchMockMaps?.[0];
          const route = map?.layers?.find((layer) => layer.id === "edgewatch-routes");
          const peer = map?.layers?.find((layer) => layer.id === "edgewatch-peer-points");
          const cluster = map?.layers?.find((layer) => layer.id === "edgewatch-clusters");
          return {
            mapCount: window.__edgewatchMockMaps?.length || 0,
            sourceCount: map?.sources?.size || 0,
            layerCount: map?.layers?.length || 0,
            handlerCount: map?.handlers?.length || 0,
            fitCount: (map?.fitBoundsCalls?.length || 0) + (map?.easeToCalls?.length || 0),
            routeWidth: route?.paint?.["line-width"],
            routeDash: route?.paint?.["line-dasharray"],
            peerRadius: peer?.paint?.["circle-radius"],
            clusterRadius: cluster?.paint?.["circle-radius"],
            accuracySource: Boolean(map?.sources?.has("edgewatch-accuracy")),
            accuracyLayers: (map?.layers || []).filter((layer) => String(layer.id).includes("accuracy")).length,
            accuracyFeatures: map?.sources?.get("edgewatch-accuracy")?.data?.features?.length || 0,
            accuracyPolygonPoints: map?.sources?.get("edgewatch-accuracy")?.data?.features?.[0]?.geometry?.coordinates?.[0]?.length || 0,
            accuracyRadii: (map?.sources?.get("edgewatch-accuracy")?.data?.features || []).map((feature) => feature.properties.radiusKm),
          };
        }
        """
    )


def layout_diagnostics(page: Any) -> dict[str, Any]:
    return page.evaluate(
        """
        () => {
          const streaming = document.getElementById("streamingActivityPanel");
          const mapPanel = document.querySelector(".map-panel");
          const cards = document.getElementById("streamGrid");
          const stats = document.getElementById("streamSummary");
          const world = document.querySelector('[data-map-mode="world"]');
          const topology = document.querySelector('[data-map-mode="topology"]');
          const mapLibre = document.getElementById("connectionMapLibre");
          const topologyMap = document.getElementById("topologyMap");
          const fallback = document.getElementById("connectionMap");
          return {
            streamingTop: streaming?.getBoundingClientRect().top,
            streamingBottom: streaming?.getBoundingClientRect().bottom,
            mapTop: mapPanel?.getBoundingClientRect().top,
            mapHeight: mapPanel?.getBoundingClientRect().height,
            cardsTop: cards?.getBoundingClientRect().top,
            cardsBottom: cards?.getBoundingClientRect().bottom,
            statsTop: stats?.getBoundingClientRect().top,
            worldPressed: world?.getAttribute("aria-pressed"),
            topologyPressed: topology?.getAttribute("aria-pressed"),
            mapLibreHidden: mapLibre?.classList.contains("hidden"),
            topologyHidden: topologyMap?.classList.contains("hidden"),
            fallbackHidden: fallback?.classList.contains("hidden"),
            scrollWidth: document.documentElement.scrollWidth,
            innerWidth: window.innerWidth,
            scrollY: window.scrollY,
            bodyVisibility: getComputedStyle(document.body).visibility,
          };
        }
        """
    )


def run_acceptance(chromium_path: str, output: Path | None = None) -> dict[str, Any]:
    console_errors: list[str] = []
    page_errors: list[str] = []
    request_failures: list[str] = []

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            executable_path=chromium_path,
            headless=True,
            args=["--disable-gpu", "--no-sandbox"],
        )
        try:
            context = browser.new_context(viewport={"width": 1440, "height": 1000})
            page = context.new_page()
            page.on(
                "console",
                lambda message: console_errors.append(message.text)
                if message.type == "error"
                else None,
            )
            page.on("pageerror", lambda error: page_errors.append(str(error)))
            page.on(
                "requestfailed",
                lambda request: request_failures.append(
                    f"{request.method} {request.url}: {request.failure}"
                ),
            )

            page.set_content(inline_document(), wait_until="load", timeout=30_000)
            page.wait_for_selector(".viewer-connection-card", timeout=15_000)
            page.wait_for_function("() => window.__edgewatchMockMaps?.length === 1", timeout=15_000)
            page.wait_for_timeout(250)

            initial_map = map_diagnostics(page)
            initial_layout = layout_diagnostics(page)
            initial_cards = page.locator("#flowList .viewer-connection-card").count()
            initial_legacy = page.locator("#flowList .flow-card").count()

            assert_true(initial_map["mapCount"] == 1, "World Map created more than one MapLibre instance")
            assert_true(initial_map["routeWidth"] == 2, "World Map route width is not fixed at 2")
            assert_true(initial_map["routeDash"] == [6, 4], "World Map dash array is not fixed at [6, 4]")
            assert_true(initial_map["peerRadius"] == 7, "Endpoint marker radius is not fixed at 7")
            assert_true(initial_map["clusterRadius"] == 11, "Cluster marker radius is not fixed at 11")
            assert_true(initial_map["accuracySource"], "Original GeoIP accuracy source is missing")
            assert_true(initial_map["accuracyLayers"] == 2, "Original GeoIP accuracy layers are missing")
            assert_true(initial_map["accuracyFeatures"] == 2, "GeoIP accuracy polygons were not rendered")
            assert_true(initial_map["accuracyPolygonPoints"] == 49, "GeoIP accuracy polygon geometry changed")
            assert_true(initial_map["accuracyRadii"] == [5, 25], "GeoIP accuracy radii changed")
            assert_true(initial_map["fitCount"] == 1, "Initial World Map should fit exactly once")
            assert_true(initial_cards == 2, "Viewer Dashboard did not render the expected connection cards")
            assert_true(initial_legacy == 0, "Legacy public flow cards rendered beside Viewer cards")
            assert_true(initial_layout["worldPressed"] == "true", "World Map was not the default mode")
            assert_true(initial_layout["topologyPressed"] == "false", "Topology was selected on initial load")
            assert_true(not initial_layout["mapLibreHidden"], "MapLibre surface is hidden in World Map mode")
            assert_true(initial_layout["topologyHidden"], "Topology surface is visible in World Map mode")
            assert_true(initial_layout["fallbackHidden"], "SVG fallback flashed after MapLibre initialization")
            assert_true(
                initial_layout["streamingBottom"] <= initial_layout["mapTop"] + 1,
                "Streaming Activity is not directly above the map in document layout",
            )
            assert_true(
                initial_layout["cardsBottom"] <= initial_layout["statsTop"] + 1,
                "Streaming statistics are not below playing-content cards",
            )
            assert_true(initial_layout["bodyVisibility"] == "visible", "Dashboard body remains hidden")

            page.evaluate("window.scrollTo(0, document.querySelector('.map-panel').offsetTop)")
            page.wait_for_timeout(50)
            stable_scroll = page.evaluate("window.scrollY")
            stable_map_top = page.locator(".map-panel").evaluate("node => node.getBoundingClientRect().top")
            stable_map_height = page.locator(".map-panel").evaluate("node => node.getBoundingClientRect().height")

            initial_snapshot_requests = page.evaluate("window.__acceptance.snapshotRequests")
            for refresh_index in range(20):
                page.evaluate("document.getElementById('refreshButton').click()")
                page.wait_for_function(
                    "expected => window.__acceptance.snapshotRequests >= expected",
                    arg=initial_snapshot_requests + refresh_index + 1,
                    timeout=10_000,
                )
                page.wait_for_timeout(35)

            refreshed_map = map_diagnostics(page)
            refreshed_layout = layout_diagnostics(page)
            refreshed_cards = page.locator("#flowList .viewer-connection-card").count()
            refreshed_legacy = page.locator("#flowList .flow-card").count()
            refreshed_map_top = page.locator(".map-panel").evaluate("node => node.getBoundingClientRect().top")
            refreshed_map_height = page.locator(".map-panel").evaluate("node => node.getBoundingClientRect().height")

            for key in ("mapCount", "sourceCount", "layerCount", "handlerCount", "fitCount"):
                assert_true(
                    refreshed_map[key] == initial_map[key],
                    f"Repeated refreshes changed MapLibre {key}: {initial_map[key]} to {refreshed_map[key]}",
                )
            assert_true(refreshed_map["routeWidth"] == 2, "Route width changed after repeated refreshes")
            assert_true(refreshed_map["routeDash"] == [6, 4], "Route dash changed after repeated refreshes")
            assert_true(refreshed_map["peerRadius"] == 7, "Endpoint radius changed after repeated refreshes")
            assert_true(refreshed_map["accuracySource"], "GeoIP accuracy source disappeared after refresh")
            assert_true(refreshed_map["accuracyLayers"] == 2, "GeoIP accuracy layers changed after refresh")
            assert_true(refreshed_map["accuracyFeatures"] == 2, "GeoIP accuracy polygons changed after refresh")
            assert_true(refreshed_map["accuracyRadii"] == [5, 25], "GeoIP accuracy radii changed after refresh")
            assert_true(refreshed_cards == initial_cards, "Viewer connection-card count changed after refresh")
            assert_true(refreshed_legacy == 0, "Legacy public connection cards appeared after refresh")
            assert_true(refreshed_layout["worldPressed"] == "true", "Refresh switched away from World Map")
            assert_true(
                abs(page.evaluate("window.scrollY") - stable_scroll) <= 1,
                "Refresh changed the page scroll position",
            )
            assert_true(
                abs(refreshed_map_top - stable_map_top) <= 1,
                "Refresh moved the map panel vertically",
            )
            assert_true(
                abs(refreshed_map_height - stable_map_height) <= 1,
                "Refresh changed the map panel height",
            )

            page.click('[data-map-mode="topology"]')
            page.wait_for_timeout(50)
            topology_selected = layout_diagnostics(page)
            assert_true(topology_selected["topologyPressed"] == "true", "Explicit topology selection failed")
            assert_true(topology_selected["worldPressed"] == "false", "World button remained selected in topology mode")
            assert_true(not topology_selected["topologyHidden"], "Topology surface is hidden after explicit selection")
            assert_true(topology_selected["mapLibreHidden"], "MapLibre surface remained visible in topology mode")

            page.evaluate(
                "window.dispatchEvent(new CustomEvent('edgewatch:snapshot', {detail: window.EdgeWatchViewerDashboard.state.snapshot}))"
            )
            page.evaluate(
                "Object.defineProperty(document, 'hidden', {configurable: true, get: () => false}); document.dispatchEvent(new Event('visibilitychange'));"
            )
            page.wait_for_timeout(150)
            topology_after_refresh = layout_diagnostics(page)
            assert_true(
                topology_after_refresh["topologyPressed"] == "true",
                "Snapshot or visibility refresh switched away from user-selected topology mode",
            )

            page.click('[data-map-mode="world"]')
            page.wait_for_timeout(100)
            world_again = layout_diagnostics(page)
            assert_true(world_again["worldPressed"] == "true", "Could not return to World Map")
            assert_true(not world_again["mapLibreHidden"], "MapLibre did not return after World Map selection")
            assert_true(map_diagnostics(page)["fitCount"] == 1, "Returning to World Map refit the camera")

            page.evaluate(
                "window.EdgeWatchMapLibre.select('conn_1985110010', {fit: true});"
            )
            page.wait_for_timeout(50)
            assert_true(map_diagnostics(page)["fitCount"] == 1, "Selecting a map connection moved the camera")

            page.click("#flowList .viewer-connection-card:first-child")
            page.wait_for_selector("#metricDrawer:not([hidden])", timeout=5_000)
            assert_true(
                "Microsoft identity platform" in page.locator("#metricDrawerTitle").inner_text(),
                "Viewer-owned connection detail drawer did not open",
            )
            page.wait_for_selector("#metricDrawerBody .viewer-detail-section", timeout=5_000)
            page.wait_for_function("() => document.getElementById('metricDrawerBody').innerText.toLowerCase().includes('origin type')", timeout=5_000)
            drawer_text = page.locator("#metricDrawerBody").inner_text().lower()
            for required in (
                "Origin type", "Process running on EdgeWatch", "oauth2-proxy",
                "oauth2-proxy.service", "Remote infrastructure location", "Client location",
                "Active flows", "Historical flows", "Collection samples",
            ):
                assert_true(required.lower() in drawer_text, f"R9 connection detail omitted {required}")
            page.locator("#metricDrawerBody details.viewer-technical-details summary").click()
            assert_true(
                page.locator("#metricDrawerBody .viewer-flow-technical-card").count() == 1,
                "Technical flow expansion did not render one flow",
            )

            desktop = layout_diagnostics(page)
            responsive: dict[str, Any] = {"desktop": desktop}
            for label, width, height in (
                ("tablet", 768, 1024),
                ("mobile", 390, 844),
            ):
                page.set_viewport_size({"width": width, "height": height})
                page.wait_for_timeout(150)
                values = layout_diagnostics(page)
                responsive[label] = values
                assert_true(
                    values["scrollWidth"] <= values["innerWidth"] + 1,
                    f"{label} layout has horizontal overflow",
                )
                assert_true(
                    values["cardsBottom"] <= values["statsTop"] + 1,
                    f"{label} layout places statistics above or over playing cards",
                )

            labels = page.evaluate(
                """() => [...document.querySelectorAll('#streamSummary > * span:first-child')]
                .map((node) => node.textContent.trim())"""
            )
            required_labels = [
                "Streams",
                "Direct Play",
                "Direct Stream",
                "Transcode",
                "Estimated Bandwidth",
            ]
            assert_true(labels == required_labels, f"Streaming labels differ: {labels}")

            filtered_console_errors = [
                value
                for value in console_errors
                if "favicon" not in value.lower() and "eventsource" not in value.lower()
            ]
            filtered_request_failures = [
                value
                for value in request_failures
                if "/api/v1/live" not in value
            ]
            assert_true(not page_errors, f"Browser page errors: {page_errors}")
            assert_true(not filtered_console_errors, f"Browser console errors: {filtered_console_errors}")
            assert_true(not filtered_request_failures, f"Browser request failures: {filtered_request_failures}")

            screenshot_files = {}
            if output:
                for label, width, height in (("desktop", 1440, 1000), ("tablet", 768, 1024), ("mobile", 390, 844)):
                    page.set_viewport_size({"width": width, "height": height})
                    page.wait_for_timeout(100)
                    shot = output.parent / f"browser-r9-{label}.png"
                    page.screenshot(path=str(shot), full_page=True)
                    screenshot_files[label] = str(shot)

            result = {
                "status": "passed",
                "browser": "Chromium",
                "browser_executable": chromium_path,
                "refreshes": 20,
                "snapshot_requests": page.evaluate("window.__acceptance.snapshotRequests"),
                "initial_map": initial_map,
                "refreshed_map": refreshed_map,
                "viewer_connection_cards": refreshed_cards,
                "legacy_public_cards": refreshed_legacy,
                "world_default": True,
                "explicit_topology_persisted": True,
                "camera_preserved": True,
                "streaming_labels": labels,
                "responsive": responsive,
                "console_errors": filtered_console_errors,
                "page_errors": page_errors,
                "request_failures": filtered_request_failures,
                "screenshots": screenshot_files,
                "r7_detail_labels": True,
                "technical_flow_expansion": True,
                "map_vendor_note": (
                    "Actual R9 dashboard HTML, CSS, app.js, Viewer Dashboard, and maplibre-edgewatch.js "
                    "ran in Chromium. The omitted MapLibre vendor runtime and PMTiles archive were replaced "
                    "with a deterministic API-compatible browser test double."
                ),
            }
            if output:
                output.parent.mkdir(parents=True, exist_ok=True)
                output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
            return result
        finally:
            browser.close()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--chromium", default="/usr/bin/chromium")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        result = run_acceptance(args.chromium, args.output)
    except (AssertionError, PlaywrightError, OSError) as error:
        failure = {"status": "failed", "error": str(error)}
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(failure, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(failure, indent=2))
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

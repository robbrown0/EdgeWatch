from __future__ import annotations

import asyncio
import json
import tempfile
import time
import unittest
import urllib.parse
from pathlib import Path
from unittest.mock import patch

from edgewatch.web import create_app


async def asgi_request(app, method: str, path: str, *, headers=None):
    messages = []
    parsed = urllib.parse.urlsplit(path)
    received = False

    async def receive():
        nonlocal received
        if received:
            return {"type": "http.disconnect"}
        received = True
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        messages.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": parsed.path,
        "raw_path": parsed.path.encode(),
        "query_string": parsed.query.encode(),
        "root_path": "",
        "headers": [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()],
        "client": ("127.0.0.1", 1234),
        "server": ("localhost", 80),
        "state": {},
    }
    await app(scope, receive, send)
    status = next(m["status"] for m in messages if m["type"] == "http.response.start")
    body = b"".join(m.get("body", b"") for m in messages if m["type"] == "http.response.body")
    return status, body


class WebViewer061Tests(unittest.TestCase):
    def make_app(self, root: Path):
        (root / "run").mkdir()
        (root / "data").mkdir()
        (root / "run/latest.json").write_text("{}")
        now = time.time()
        __import__("os").utime(root / "run/latest.json", (now, now))
        config = root / "config.toml"
        config.write_text(
            f'''[app]\ndata_dir="{root / "data"}"\nruntime_dir="{root / "run"}"\nsample_interval_seconds=60\n[web]\nallowed_hosts=["localhost","127.0.0.1"]\n'''
        )
        return create_app(str(config))

    @staticmethod
    def headers(role="EdgeWatch.Viewer"):
        return {
            "host": "localhost",
            "x-auth-request-email": "viewer@example.invalid",
            "x-auth-request-groups": role,
        }

    def request(self, app, method, path, **kwargs):
        return asyncio.run(asgi_request(app, method, path, **kwargs))

    def test_viewer_and_admin_can_read_sanitized_viewer_summary(self):
        payload = {
            "ok": True,
            "connections": {"items": []},
            "edge_protection": {},
            "recent_protection_activity": {},
            "display_state_metadata": {},
        }
        with tempfile.TemporaryDirectory() as folder:
            app = self.make_app(Path(folder))
            for role in ("EdgeWatch.Viewer", "EdgeWatch.Admin"):
                with patch("edgewatch.web._admin_helper_request", return_value=payload) as helper:
                    status, body = self.request(
                        app,
                        "GET",
                        "/api/v1/viewer/summary?scope=active&connection_limit=50&activity_limit=10",
                        headers=self.headers(role),
                    )
                self.assertEqual(status, 200)
                self.assertEqual(json.loads(body), payload)
                self.assertEqual(
                    helper.call_args.args[0],
                    {
                        "action": "viewer-summary",
                        "scope": "active",
                        "connection_limit": 50,
                        "activity_limit": 10,
                    },
                )

    def test_viewer_routes_require_authentication_and_reject_unknown_role(self):
        with tempfile.TemporaryDirectory() as folder:
            app = self.make_app(Path(folder))
            status, _ = self.request(app, "GET", "/api/v1/viewer/summary", headers={"host": "localhost"})
            self.assertEqual(status, 401)
            status, _ = self.request(
                app, "GET", "/api/v1/viewer/summary", headers=self.headers("Default Access")
            )
            self.assertEqual(status, 403)

    def test_viewer_cannot_access_existing_action_api(self):
        with tempfile.TemporaryDirectory() as folder:
            app = self.make_app(Path(folder))
            status, _ = self.request(app, "GET", "/api/v1/admin/protection", headers=self.headers())
            self.assertEqual(status, 403)

    def test_bounded_parameters_are_rejected_before_helper(self):
        with tempfile.TemporaryDirectory() as folder:
            app = self.make_app(Path(folder))
            for path in (
                "/api/v1/viewer/summary?connection_limit=76",
                "/api/v1/viewer/summary?activity_limit=26",
                "/api/v1/viewer/protection/activity?limit=51",
            ):
                with patch("edgewatch.web._admin_helper_request") as helper:
                    status, _ = self.request(app, "GET", path, headers=self.headers())
                self.assertEqual(status, 422, path)
                helper.assert_not_called()

    def test_detail_identifier_blocks_idor_and_sql_payloads(self):
        with tempfile.TemporaryDirectory() as folder:
            app = self.make_app(Path(folder))
            for key in ("1", "conn_../../admin", "conn_" + "a" * 19, "conn_' OR 1=1--"):
                with patch("edgewatch.web._admin_helper_request") as helper:
                    status, _ = self.request(
                        app,
                        "GET",
                        "/api/v1/viewer/connections/" + urllib.parse.quote(key, safe=""),
                        headers=self.headers(),
                    )
                self.assertEqual(status, 404, key)
                helper.assert_not_called()

    def test_connection_diagnostics_are_admin_only(self):
        with tempfile.TemporaryDirectory() as folder:
            app = self.make_app(Path(folder))
            for path in (
                "/api/v1/admin/connections/diagnostics",
                "/api/v1/admin/connections/query?origin_type=local_process&limit=25",
            ):
                status, _ = self.request(app, "GET", path, headers={"host": "localhost"})
                self.assertEqual(status, 401, path)
                status, _ = self.request(app, "GET", path, headers=self.headers("EdgeWatch.Viewer"))
                self.assertEqual(status, 403, path)

    def test_admin_connection_query_uses_bounded_allowlisted_helper_request(self):
        payload = {"ok": True, "items": [], "count": 0}
        with tempfile.TemporaryDirectory() as folder:
            app = self.make_app(Path(folder))
            path = "/api/v1/admin/connections/query?remote_ip=203.0.113.5&origin_type=local_process&limit=25"
            with patch("edgewatch.web._admin_helper_request", return_value=payload) as helper:
                status, body = self.request(app, "GET", path, headers=self.headers("EdgeWatch.Admin"))
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body), payload)
            self.assertEqual(
                helper.call_args.args[0],
                {
                    "action": "connection-query",
                    "filters": {"remote_ip": "203.0.113.5", "origin_type": "local_process"},
                    "active_only": False,
                    "limit": 25,
                    "cursor": "",
                },
            )

    def test_rendered_root_health_and_build_card_share_metadata(self):
        with tempfile.TemporaryDirectory() as folder:
            app = self.make_app(Path(folder))
            status, html = self.request(app, "GET", "/", headers=self.headers())
            self.assertEqual(status, 200)
            text = html.decode()
            self.assertIn("EdgeWatch 0.6.1 R9", text)
            self.assertIn("?v=0.6.1-r9", text)
            self.assertNotIn("__EDGEWATCH_", text)
            status, body = self.request(app, "GET", "/healthz", headers={"host": "localhost"})
            self.assertEqual(status, 200)
            health = json.loads(body)
            self.assertEqual(
                (health["version"], health["revision"], health["build"], health["asset_cache_key"]),
                ("0.6.1", "R9", "0.6.1 R9", "0.6.1-r9"),
            )


if __name__ == "__main__":
    unittest.main()

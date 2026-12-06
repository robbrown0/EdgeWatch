from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
import urllib.parse
from pathlib import Path
from unittest.mock import patch

from edgewatch.web import create_app


async def asgi_request(app, method: str, path: str, *, headers=None, body: bytes = b""):
    messages = []
    parsed = urllib.parse.urlsplit(path)
    received = False
    async def receive():
        nonlocal received
        if received:
            return {"type": "http.disconnect"}
        received = True
        return {"type": "http.request", "body": body, "more_body": False}
    async def send(message):
        messages.append(message)
    scope = {
        "type": "http", "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1", "method": method, "scheme": "http",
        "path": parsed.path, "raw_path": parsed.path.encode(), "query_string": parsed.query.encode(),
        "root_path": "", "headers": [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()],
        "client": ("127.0.0.1", 12345), "server": ("localhost", 80), "state": {},
    }
    await app(scope, receive, send)
    status = next(m["status"] for m in messages if m["type"] == "http.response.start")
    response = b"".join(m.get("body", b"") for m in messages if m["type"] == "http.response.body")
    return status, response


class WebReputationR14Tests(unittest.TestCase):
    def make_app(self, root: Path):
        config = root / "config.toml"
        config.write_text(f'''[app]\ndata_dir = "{root / 'data'}"\nruntime_dir = "{root / 'run'}"\n[web]\nallowed_hosts = ["localhost", "127.0.0.1"]\n''')
        (root / "run").mkdir(parents=True, exist_ok=True)
        return create_app(str(config))

    @staticmethod
    def headers(role: str = "EdgeWatch.Admin", action: str | None = None):
        result = {"host": "localhost", "x-auth-request-email": "admin@example.com",
                  "x-auth-request-groups": role}
        if action:
            result.update({"origin": "http://localhost", "content-type": "application/json",
                           "x-edgewatch-action": action})
        return result

    def request(self, app, method, path, **kwargs):
        return asyncio.run(asgi_request(app, method, path, **kwargs))

    def test_live_read_apis_are_admin_only_and_use_stable_helper_actions(self):
        routes = {
            "/api/v1/admin/reputation/activity": "reputation-activity",
            "/api/v1/admin/reputation/ip/8.8.8.8/detail": "reputation-ip-detail",
            "/api/v1/admin/reputation/ip/8.8.8.8/timeline": "reputation-ip-timeline",
            "/api/v1/admin/reputation/provider-health": "reputation-provider-health",
            "/api/v1/admin/reputation/filters": "reputation-filter-values",
        }
        with tempfile.TemporaryDirectory() as folder:
            app = self.make_app(Path(folder))
            for path, action in routes.items():
                status, _ = self.request(app, "GET", path, headers=self.headers("EdgeWatch.Viewer"))
                self.assertEqual(status, 403, path)
                with patch("edgewatch.web._admin_helper_request", return_value={"ok": True}) as helper:
                    status, body = self.request(app, "GET", path, headers=self.headers())
                self.assertEqual(status, 200, (path, body))
                self.assertEqual(helper.call_args.args[0]["action"], action)

    def test_live_activity_defaults_are_bounded(self):
        with tempfile.TemporaryDirectory() as folder:
            app = self.make_app(Path(folder))
            with patch("edgewatch.web._admin_helper_request", return_value={"ok": True, "items": []}) as helper:
                status, _ = self.request(app, "GET", "/api/v1/admin/reputation/activity", headers=self.headers())
            self.assertEqual(status, 200)
            self.assertEqual(helper.call_args.args[0], {"action": "reputation-activity", "after_id": 0, "limit": 50, "filters": {}})

    def test_live_activity_forwards_validated_cursor_and_repeated_filters(self):
        with tempfile.TemporaryDirectory() as folder:
            app = self.make_app(Path(folder))
            with patch("edgewatch.web._admin_helper_request", return_value={"ok": True, "items": []}) as helper:
                status, _ = self.request(
                    app,
                    "GET",
                    "/api/v1/admin/reputation/activity?after_id=17&limit=50&direction=inbound&direction=manual&address_family=ipv6&provider=greynoise&enforcement_eligible=false",
                    headers=self.headers(),
                )
            self.assertEqual(status, 200)
            self.assertEqual(helper.call_args.args[0], {
                "action": "reputation-activity",
                "after_id": 17,
                "limit": 50,
                "filters": {
                    "direction": ["inbound", "manual"],
                    "address_family": ["ipv6"],
                    "provider": ["greynoise"],
                    "enforcement_eligible": ["false"],
                },
            })

    def test_live_activity_rejects_out_of_range_page_size(self):
        with tempfile.TemporaryDirectory() as folder:
            app = self.make_app(Path(folder))
            with patch("edgewatch.web._admin_helper_request") as helper:
                status, _ = self.request(
                    app,
                    "GET",
                    "/api/v1/admin/reputation/activity?limit=51",
                    headers=self.headers(),
                )
            self.assertEqual(status, 422)
            helper.assert_not_called()

    def test_manual_refresh_keeps_existing_csrf_action_boundary(self):
        with tempfile.TemporaryDirectory() as folder:
            app = self.make_app(Path(folder))
            body = json.dumps({"ip": "8.8.8.8", "force": True, "providers": ["abuseipdb"]}).encode()
            status, _ = self.request(app, "POST", "/api/v1/admin/reputation/query",
                                     headers=self.headers(action="wrong-action"), body=body)
            self.assertEqual(status, 403)
            with patch("edgewatch.web._admin_helper_request", return_value={"ok": True, "result": {}}) as helper:
                status, _ = self.request(app, "POST", "/api/v1/admin/reputation/query",
                                         headers=self.headers(action="admin-reputation-query"), body=body)
            self.assertEqual(status, 200)
            self.assertEqual(helper.call_args.args[0]["actor"], "admin@example.com")

    def test_overlong_ip_is_rejected_before_helper(self):
        with tempfile.TemporaryDirectory() as folder:
            app = self.make_app(Path(folder))
            with patch("edgewatch.web._admin_helper_request") as helper:
                status, _ = self.request(app, "GET", "/api/v1/admin/reputation/ip/" + "1" * 65 + "/detail", headers=self.headers())
            self.assertEqual(status, 400)
            helper.assert_not_called()


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from edgewatch.web import create_app


async def asgi_request(
    app,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes = b"",
):
    raw_headers = [
        (key.lower().encode(), value.encode())
        for key, value in (headers or {}).items()
    ]
    messages: list[dict[str, object]] = []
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
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": "",
        "headers": raw_headers,
        "client": ("127.0.0.1", 12345),
        "server": ("localhost", 80),
        "state": {},
    }
    await app(scope, receive, send)
    status = next(
        message["status"]
        for message in messages
        if message["type"] == "http.response.start"
    )
    response_body = b"".join(
        message.get("body", b"")
        for message in messages
        if message["type"] == "http.response.body"
    )
    return status, response_body


class WebReputationR12Tests(unittest.TestCase):
    def make_app(self, base: Path):
        config = base / "config.toml"
        config.write_text(
            f"""
[app]
data_dir = "{base / 'data'}"
runtime_dir = "{base / 'run'}"
[web]
allowed_hosts = ["localhost", "127.0.0.1"]
""",
            encoding="utf-8",
        )
        (base / "run").mkdir(parents=True, exist_ok=True)
        return create_app(str(config))

    def request(self, app, method: str, path: str, *, headers=None, body=b""):
        return asyncio.run(
            asgi_request(app, method, path, headers=headers, body=body)
        )

    @staticmethod
    def admin_headers(action: str | None = None) -> dict[str, str]:
        headers = {
            "host": "localhost",
            "x-auth-request-email": "admin@example.com",
            "x-auth-request-groups": "EdgeWatch.Admin",
        }
        if action:
            headers.update(
                {
                    "origin": "http://localhost",
                    "content-type": "application/json",
                    "x-edgewatch-action": action,
                }
            )
        return headers

    def test_reputation_status_requires_admin_role(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            app = self.make_app(Path(folder))
            viewer = {
                "host": "localhost",
                "x-auth-request-email": "viewer@example.com",
                "x-auth-request-groups": "EdgeWatch.Viewer",
            }
            status, _ = self.request(
                app,
                "GET",
                "/api/v1/admin/reputation",
                headers=viewer,
            )
            self.assertEqual(status, 403)

            with patch(
                "edgewatch.web._admin_helper_request",
                return_value={
                    "ok": True,
                    "configuration": {"mode": "observe_only"},
                    "runtime": {"enforcement_enabled": False},
                },
            ) as helper:
                status, body = self.request(
                    app,
                    "GET",
                    "/api/v1/admin/reputation",
                    headers=self.admin_headers(),
                )
            self.assertEqual(status, 200, body)
            helper.assert_called_once_with({"action": "reputation-status"})

    def test_reputation_query_requires_action_header_and_passes_actor(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            app = self.make_app(Path(folder))
            request_body = json.dumps(
                {
                    "ip": "8.8.8.8",
                    "force": True,
                    "providers": ["abuseipdb", "greynoise"],
                }
            ).encode()

            wrong = self.admin_headers("admin-config-validate")
            status, _ = self.request(
                app,
                "POST",
                "/api/v1/admin/reputation/query",
                headers=wrong,
                body=request_body,
            )
            self.assertEqual(status, 403)

            with patch(
                "edgewatch.web._admin_helper_request",
                return_value={
                    "ok": True,
                    "result": {
                        "ip": "8.8.8.8",
                        "score": 92,
                        "observe_only": True,
                        "enforcement_enabled": False,
                    },
                },
            ) as helper:
                status, body = self.request(
                    app,
                    "POST",
                    "/api/v1/admin/reputation/query",
                    headers=self.admin_headers("admin-reputation-query"),
                    body=request_body,
                )
            self.assertEqual(status, 200, body)
            helper.assert_called_once_with(
                {
                    "ip": "8.8.8.8",
                    "force": True,
                    "providers": ["abuseipdb", "greynoise"],
                    "action": "reputation-query",
                    "actor": "admin@example.com",
                }
            )


if __name__ == "__main__":
    unittest.main()

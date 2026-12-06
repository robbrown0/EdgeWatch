from __future__ import annotations

import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from edgewatch.admin_client import (
    MAX_RESPONSE_BYTES,
    AdminHelperResponseTooLarge,
    request_admin_helper,
)
from edgewatch.flow_intelligence import socket_observation
from edgewatch.flow_storage import FlowStorage
from edgewatch.parsers import SocketFlow


class ConnectionPaginationR9Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.storage = FlowStorage(Path(self.temp.name) / "connections.db")
        self.storage.initialize()

    def tearDown(self) -> None:
        self.temp.cleanup()

    @staticmethod
    def row(index: int, *, active: bool = True, remote: str = "203.0.113.10") -> dict[str, object]:
        flow = SocketFlow(
            local_host="192.0.2.10",
            local_port=40000 + index,
            remote_host=remote,
            remote_port=443,
            process="worker-a" if index % 2 else "worker-b",
            pid=1000 + index,
            uid=995,
            inode=10000 + index,
            socket_cookie=f"cookie{index}",
            cgroup="/system.slice/edgewatch-agent.service",
            netns="netns:1",
            process_start_time=777,
            username="edgewatch",
            executable="python",
            systemd_unit="edgewatch-agent.service",
        )
        value = socket_observation(
            flow,
            now=1000 + index,
            listener_ports=set(),
            local_addresses={"192.0.2.10", "127.0.0.1", "::1"},
            host_netns="netns:1",
            geo={"organization": "Example Provider"},
            dns_evidence=[],
        )
        value["active"] = active
        return value

    def seed(self, count: int) -> None:
        self.storage.observe([self.row(index) for index in range(count)], now=2000)

    def test_default_and_max_page_sizes(self) -> None:
        self.seed(100)
        first = self.storage.query_page({})
        self.assertEqual(first["count"], 25)
        self.assertTrue(first["has_more"])
        self.assertTrue(first["next_cursor"])
        maximum = self.storage.query_page({}, limit=50)
        self.assertEqual(maximum["count"], 50)

    def test_cursor_returns_all_rows_without_duplicates(self) -> None:
        self.seed(123)
        cursor = None
        seen: list[str] = []
        while True:
            page = self.storage.query_page({}, limit=25, cursor=cursor)
            seen.extend(str(item["flow_id"]) for item in page["items"])
            if not page["has_more"]:
                break
            cursor = page["next_cursor"]
        self.assertEqual(len(seen), 123)
        self.assertEqual(len(set(seen)), 123)

    def test_concurrent_insert_is_excluded_from_frozen_cursor_sequence(self) -> None:
        self.seed(60)
        first = self.storage.query_page({}, limit=25)
        self.storage.observe([self.row(999)], now=3000, successful_sources=())
        cursor = first["next_cursor"]
        remaining: list[str] = []
        while cursor:
            page = self.storage.query_page({}, limit=25, cursor=cursor)
            remaining.extend(str(item["flow_id"]) for item in page["items"])
            cursor = page["next_cursor"] if page["has_more"] else None
        self.assertNotIn("flow-0999", remaining)
        self.assertEqual(len(first["items"]) + len(remaining), 60)

    def test_cursor_rejects_malformed_and_filter_mismatch(self) -> None:
        self.seed(30)
        with self.assertRaisesRegex(ValueError, "cursor"):
            self.storage.query_page({}, cursor="not+base64")
        first = self.storage.query_page({}, limit=10)
        with self.assertRaisesRegex(ValueError, "does not match"):
            self.storage.query_page({"remote_ip": "203.0.113.10"}, cursor=first["next_cursor"])

    def test_filters_and_active_only_continue_across_pages(self) -> None:
        self.storage.observe([self.row(i, remote="203.0.113.20" if i % 2 else "203.0.113.10") for i in range(80)], now=2000)
        first = self.storage.query_page({"process": "worker-a"}, active_only=True, limit=25)
        self.assertEqual(first["count"], 25)
        second = self.storage.query_page({"process": "worker-a"}, active_only=True, limit=25, cursor=first["next_cursor"])
        self.assertEqual(second["count"], 15)
        self.assertTrue(all(item["process_details"]["name"] == "worker-a" for item in first["items"] + second["items"]))


class AdminProtocolR9Tests(unittest.TestCase):
    def _serve(self, payload: bytes) -> tuple[Path, threading.Thread]:
        path = Path(self.temp.name) / "admin.sock"
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(path))
        server.listen(1)
        def run() -> None:
            connection, _ = server.accept()
            try:
                connection.recv(4096)
                connection.sendall(payload)
            finally:
                connection.close()
                server.close()
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        return path, thread

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_response_above_old_ceiling_below_two_mib_succeeds(self) -> None:
        body = json.dumps({"ok": True, "data": "x" * 250_000}, separators=(",", ":")).encode() + b"\n"
        path, thread = self._serve(body)
        result = request_admin_helper({"action": "test"}, path)
        thread.join(timeout=2)
        self.assertEqual(len(result["data"]), 250_000)

    def test_oversized_response_is_drained_then_rejected(self) -> None:
        body = json.dumps({"ok": True, "data": "x" * (MAX_RESPONSE_BYTES + 1024)}, separators=(",", ":")).encode() + b"\n"
        path, thread = self._serve(body)
        with self.assertRaises(AdminHelperResponseTooLarge):
            request_admin_helper({"action": "test"}, path)
        thread.join(timeout=3)
        self.assertFalse(thread.is_alive())


if __name__ == "__main__":
    unittest.main()

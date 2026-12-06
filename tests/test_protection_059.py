from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from edgewatch.protection import ProtectionStorage


class FakeNft:
    def __init__(self):
        self.commands = []
    def __call__(self, args, _timeout=8.0):
        self.commands.append(args)
        return 0, "", ""


class ProtectionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.runner = FakeNft()
        self.store = ProtectionStorage(Path(self.temp.name) / "protection.db", runner=self.runner)
        self.store.initialize()
    def tearDown(self):
        self.temp.cleanup()

    def activity(self, ip="203.0.113.10", ts=1000, rule="http-path-traversal"):
        # TEST-NET is not global, so use a real public documentation-safe resolver address.
        ip = "8.8.8.8" if ip == "203.0.113.10" else ip
        return {"threat": {"category": "Path traversal", "rule_ids": [rule], "observed": {"ip": ip, "observed_ts": ts, "path": "/../../.env", "status": 308}}}

    def test_default_known_attack_policy_blocks_and_logs(self):
        actions = self.store.process_activities([self.activity()], now=1000)
        self.assertEqual(len(actions), 1)
        status = self.store.status(now=1001)
        self.assertEqual(status["active_blocks"], 1)
        self.assertEqual(status["blocks"][0]["source"], "automatic")
        self.assertTrue(any(row["event_type"] == "blocked" for row in status["audit"]))

    def test_duplicate_collector_cycle_is_idempotent(self):
        self.store.process_activities([self.activity()], now=1000)
        self.store.process_activities([self.activity()], now=1001)
        status = self.store.status(now=1001)
        self.assertEqual(status["blocks"][0]["occurrence_count"], 1)

    def test_allow_temporarily_removes_block_and_suppresses_reblock(self):
        self.store.process_activities([self.activity()], now=1000)
        self.store.allow(ip="8.8.8.8", actor="admin@example.com", allow_seconds=3600, now=1010)
        self.store.process_activities([self.activity(ts=1020)], now=1020)
        status = self.store.status(now=1020)
        self.assertEqual(status["active_blocks"], 0)
        self.assertEqual(len(status["exceptions"]), 1)

    def test_policy_threshold(self):
        self.store.update_policy(rule_id="http-admin-surface-probe", enabled=True, threshold=2, window_seconds=300, block_seconds=3600, actor="admin", now=900)
        self.assertEqual(self.store.process_activities([self.activity(ts=1000, rule="http-admin-surface-probe")], now=1000), [])
        actions = self.store.process_activities([self.activity(ts=1010, rule="http-admin-surface-probe")], now=1010)
        self.assertEqual(len(actions), 1)

    def test_policy_callback_separates_detection_from_firewall_enforcement(self):
        requests = []

        def blocker(request):
            requests.append(request)
            return {"ip": request["ip"], "active": True, "source": "automatic"}

        actions = self.store.process_activities([self.activity()], now=1000, block_callback=blocker)
        self.assertEqual(len(actions), 1)
        self.assertEqual(requests[0]["rule_id"], "http-path-traversal")
        self.assertEqual(requests[0]["source"], "automatic")
        self.assertFalse(any(args[0] == "/usr/sbin/nft" for args in self.runner.commands))


    def test_detection_only_expiry_does_not_call_nft(self):
        store = ProtectionStorage(
            Path(self.temp.name) / "detection-only.db",
            runner=self.runner,
            firewall_enabled=False,
        )
        store.initialize()
        with store.connect() as connection:
            connection.execute(
                """INSERT INTO blocks(ip,rule_id,category,reason,source,created_at,expires_at,active,actor,occurrence_count,last_seen_at,nft_applied)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                ("8.8.4.4", "manual", "Manual", "test", "manual", 100, 160, 1, "admin", 1, 100, 1),
            )
            connection.commit()
        self.assertEqual(store.expire(now=161), 1)
        self.assertEqual(store.status(now=161)["active_blocks"], 0)
        self.assertEqual(self.runner.commands, [])

    def test_firewall_preflight_uses_read_only_ruleset_query(self):
        result = self.store.firewall_preflight()
        self.assertEqual(result, {"backend": "nftables", "netlink_available": True})
        self.assertEqual(self.runner.commands[-1], ["/usr/sbin/nft", "list", "ruleset"])

    def test_firewall_preflight_surfaces_netlink_failure(self):
        failing = ProtectionStorage(
            Path(self.temp.name) / "preflight-failure.db",
            runner=lambda _args, _timeout=8.0: (1, "", "Unable to initialize Netlink socket"),
        )
        with self.assertRaisesRegex(RuntimeError, "Netlink socket"):
            failing.firewall_preflight()

    def test_default_runner_accepts_timeout_argument(self):
        code, _out, _err = ProtectionStorage._run(["/bin/true"], 1.0)
        self.assertEqual(code, 0)

    def test_private_ip_cannot_be_blocked(self):
        with self.assertRaises(ValueError):
            self.store.block(ip="127.0.0.1", rule_id="manual", category="Manual", reason="test", seconds=60, source="manual", actor="admin", now=1)

    def test_expired_block_is_deactivated(self):
        self.store.block(ip="8.8.4.4", rule_id="manual", category="Manual", reason="test", seconds=60, source="manual", actor="admin", now=100)
        self.assertEqual(self.store.expire(now=161), 1)
        self.assertEqual(self.store.status(now=161)["active_blocks"], 0)


class ProtectionSchemaMigrationTests(unittest.TestCase):
    def test_legacy_unique_ip_active_schema_migrates_without_losing_history(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "legacy-protection.db"
            connection = sqlite3.connect(path)
            connection.executescript(
                """CREATE TABLE blocks (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 ip TEXT NOT NULL,
 rule_id TEXT NOT NULL,
 category TEXT NOT NULL,
 reason TEXT NOT NULL,
 source TEXT NOT NULL CHECK(source IN ('automatic','manual')),
 created_at INTEGER NOT NULL,
 expires_at INTEGER,
 active INTEGER NOT NULL CHECK(active IN (0,1)),
 actor TEXT NOT NULL,
 occurrence_count INTEGER NOT NULL DEFAULT 1,
 last_seen_at INTEGER NOT NULL,
 nft_applied INTEGER NOT NULL DEFAULT 0,
 UNIQUE(ip, active)
);"""
            )
            rows = (
                ("8.8.8.8", "manual", "Manual", "older block", "manual", 100, 160, 0, "admin", 1, 100, 1),
                ("8.8.8.8", "manual", "Manual", "new block", "manual", 200, 260, 1, "admin", 1, 200, 1),
            )
            connection.executemany(
                """INSERT INTO blocks(
 ip,rule_id,category,reason,source,created_at,expires_at,active,actor,occurrence_count,last_seen_at,nft_applied
) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                rows,
            )
            connection.commit()
            connection.close()

            runner = FakeNft()
            store = ProtectionStorage(path, runner=runner, firewall_enabled=False)
            store.initialize()
            self.assertEqual(store.expire(now=300), 1)

            with store.connect() as migrated:
                history = migrated.execute(
                    "SELECT id,active FROM blocks WHERE ip=? ORDER BY id", ("8.8.8.8",)
                ).fetchall()
                indexes = migrated.execute("PRAGMA index_list('blocks')").fetchall()
            self.assertEqual([int(row["active"]) for row in history], [0, 0])
            self.assertTrue(
                any(str(row["name"]) == "idx_blocks_one_active_ip" and int(row["partial"]) == 1 for row in indexes)
            )

            store.block(
                ip="8.8.8.8",
                rule_id="manual",
                category="Manual",
                reason="third block",
                seconds=60,
                source="manual",
                actor="admin",
                now=400,
            )
            status = store.status(now=401)
            self.assertEqual(status["active_blocks"], 1)
            self.assertEqual(len([row for row in status["blocks"] if row["ip"] == "8.8.8.8"]), 3)


class ProtectionManagementTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.runner = FakeNft()
        self.store = ProtectionStorage(Path(self.temp.name) / "management.db", runner=self.runner)
        self.store.initialize()

    def tearDown(self):
        self.temp.cleanup()

    def test_unblock_does_not_create_allow_exception(self):
        self.store.block(ip="8.8.8.8", rule_id="manual", category="Manual", reason="test", seconds=3600, source="manual", actor="admin", now=100)
        result = self.store.unblock(ip="8.8.8.8", actor="admin", now=110)
        status = self.store.status(now=111)
        self.assertFalse(result["active"])
        self.assertEqual(status["active_blocks"], 0)
        self.assertEqual(status["exceptions"], [])
        self.assertTrue(any(row["event_type"] == "unblocked" for row in status["audit"]))

    def test_remove_exception_preserves_history(self):
        self.store.allow(ip="8.8.4.4", actor="admin", allow_seconds=3600, now=100)
        result = self.store.remove_exception(ip="8.8.4.4", actor="admin", now=120)
        status = self.store.status(now=121)
        self.assertEqual(result["removed"], 1)
        self.assertEqual(status["exceptions"], [])
        self.assertTrue(any(row["event_type"] == "allow_removed" for row in status["audit"]))

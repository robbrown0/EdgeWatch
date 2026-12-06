from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import sqlite3
import subprocess  # nosec B404
import time
from collections.abc import Iterable, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from .intelligent_blocking import (
    decode_decision,
    store_decision,
)
from .intelligent_blocking import (
    evaluate as evaluate_intelligent,
)
from .intelligent_blocking import (
    initialize_schema as initialize_intelligent_schema,
)
from .intelligent_blocking import (
    load_policy as load_intelligent_policy,
)
from .intelligent_blocking import (
    update_policy as update_intelligent_policy,
)
from .scan_patterns import protected

DEFAULT_DB_PATH = Path("/var/lib/edgewatch/control/protection.db")
DEFAULT_REPUTATION_DB_PATH = Path("/var/lib/edgewatch/control/reputation.db")
NFT = "/usr/sbin/nft"
TABLE_FAMILY = "inet"
TABLE_NAME = "edgewatch"
CHAIN_NAME = "input"
SET_V4 = "blocked_ipv4"
SET_V6 = "blocked_ipv6"
MAX_BLOCK_SECONDS = 365 * 24 * 60 * 60

DEFAULT_POLICIES = (
    ("http-route-scan", "Distinct route probing", 1, 1, 120, 300),
    ("http-sensitive-sweep", "Sensitive-file sweep", 1, 1, 120, 300),
    ("http-proxy-probing", "Open-proxy probing", 1, 1, 120, 300),
    ("http-api-schema-discovery", "Repeated API schema discovery", 1, 5, 300, 300),
    ("http-runtime-discovery", "Repeated runtime diagnostics discovery", 1, 5, 300, 300),
    ("http-path-traversal", "Path traversal", 1, 1, 300, 86400),
    ("http-secret-discovery", "Secret discovery", 1, 1, 300, 86400),
    ("http-cloud-metadata", "Cloud metadata discovery", 1, 1, 300, 86400),
    ("http-exploit-probe", "Known exploit probe", 1, 1, 300, 604800),
    ("http-admin-surface-probe", "Administrative surface probe", 0, 5, 300, 86400),
    ("http-known-scanner-agent", "Known scanner", 0, 5, 300, 86400),
    ("http-unexpected-method", "Unexpected HTTP method", 0, 3, 300, 3600),
)

SCHEMA = """
PRAGMA journal_mode=DELETE;
PRAGMA synchronous=FULL;
PRAGMA busy_timeout=5000;
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS policies (
 rule_id TEXT PRIMARY KEY,
 name TEXT NOT NULL,
 enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
 threshold INTEGER NOT NULL CHECK(threshold BETWEEN 1 AND 1000),
 window_seconds INTEGER NOT NULL CHECK(window_seconds BETWEEN 60 AND 86400),
 block_seconds INTEGER NOT NULL CHECK(block_seconds BETWEEN 60 AND 31536000),
 updated_at INTEGER NOT NULL,
 updated_by TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS observed_events (
 event_key TEXT PRIMARY KEY,
 ts INTEGER NOT NULL,
 ip TEXT NOT NULL,
 rule_id TEXT NOT NULL,
 category TEXT NOT NULL,
 path TEXT NOT NULL,
 status INTEGER,
 FOREIGN KEY(rule_id) REFERENCES policies(rule_id)
);
CREATE INDEX IF NOT EXISTS idx_observed_rule_ip_ts ON observed_events(rule_id, ip, ts DESC);
CREATE TABLE IF NOT EXISTS blocks (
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
 nft_applied INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_blocks_active_expiry ON blocks(active, expires_at, created_at DESC);
CREATE TABLE IF NOT EXISTS exceptions (
 ip TEXT PRIMARY KEY,
 created_at INTEGER NOT NULL,
 expires_at INTEGER,
 actor TEXT NOT NULL,
 reason TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_events (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 ts INTEGER NOT NULL,
 event_type TEXT NOT NULL,
 ip TEXT NOT NULL,
 rule_id TEXT NOT NULL,
 detail TEXT NOT NULL,
 actor TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(ts DESC, id DESC);
"""


def _text(value: object, limit: int = 300) -> str:
    return str(value or "").strip()[:limit]


def _validate_ip(value: object, *, public_only: bool = True) -> str:
    ip = ipaddress.ip_address(_text(value, 64))
    if public_only and (not ip.is_global or ip.is_loopback or ip.is_private or ip.is_link_local):
        raise ValueError("Only public source IP addresses may be blocked")
    return ip.compressed


class ProtectionStorage:
    def __init__(self, path: str | Path = DEFAULT_DB_PATH, runner=None, *, firewall_enabled: bool = True, reputation_path: str | Path | None = None):
        self.path = Path(path)
        self.reputation_path = Path(reputation_path) if reputation_path is not None else self.path.with_name("reputation.db")
        self.runner = runner or self._run
        self.firewall_enabled = bool(firewall_enabled)

    @staticmethod
    def _run(args: list[str], timeout: float = 8.0) -> tuple[int, str, str]:
        try:
            result = subprocess.run(  # nosec B603
                args, capture_output=True, text=True, timeout=timeout, check=False,
                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"},
            )
            return result.returncode, result.stdout.strip(), result.stderr.strip()
        except (OSError, subprocess.TimeoutExpired) as exc:
            return 127, "", str(exc)

    @contextmanager
    def connect(self):
        connection = sqlite3.connect(self.path, timeout=5.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout=5000")
        connection.execute("PRAGMA foreign_keys=ON")
        try:
            yield connection
        finally:
            connection.close()

    @staticmethod
    def _index_columns(connection: sqlite3.Connection, index_name: str) -> tuple[str, ...]:
        safe_name = str(index_name).replace('"', '""')
        return tuple(
            str(row[2])
            for row in connection.execute(f'PRAGMA index_info("{safe_name}")').fetchall()
        )

    def _migrate_blocks_schema(self, connection: sqlite3.Connection) -> None:
        legacy_unique = False
        for row in connection.execute("PRAGMA index_list('blocks')").fetchall():
            if not int(row[2]):
                continue
            if self._index_columns(connection, str(row[1])) == ("ip", "active"):
                legacy_unique = True
                break

        if legacy_unique:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("DROP TABLE IF EXISTS blocks_edgewatch_v2")
            connection.execute(
                """CREATE TABLE blocks_edgewatch_v2 (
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
 nft_applied INTEGER NOT NULL DEFAULT 0
)"""
            )
            connection.execute(
                """INSERT INTO blocks_edgewatch_v2(
 id,ip,rule_id,category,reason,source,created_at,expires_at,active,actor,occurrence_count,last_seen_at,nft_applied
) SELECT id,ip,rule_id,category,reason,source,created_at,expires_at,active,actor,occurrence_count,last_seen_at,nft_applied FROM blocks"""
            )
            connection.execute("DROP TABLE blocks")
            connection.execute("ALTER TABLE blocks_edgewatch_v2 RENAME TO blocks")
            connection.commit()

        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_blocks_active_expiry ON blocks(active, expires_at, created_at DESC)"
        )
        connection.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_blocks_one_active_ip ON blocks(ip) WHERE active=1"
        )

    def initialize(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as connection:
            connection.executescript(SCHEMA)
            self._migrate_blocks_schema(connection)
            initialize_intelligent_schema(connection)
            now = int(time.time())
            connection.executemany(
                """INSERT OR IGNORE INTO policies(rule_id,name,enabled,threshold,window_seconds,block_seconds,updated_at,updated_by)
                   VALUES(?,?,?,?,?,?,?,?)""",
                [(*row, now, "release-default") for row in DEFAULT_POLICIES],
            )
            connection.commit()

    def firewall_preflight(self) -> dict[str, object]:
        code, _out, err = self.runner([NFT, "list", "ruleset"], 8.0)
        if code != 0:
            raise RuntimeError(
                f"nftables preflight failed: {err or 'unable to communicate with the kernel ruleset'}"
            )
        return {"backend": "nftables", "netlink_available": True}

    def ensure_firewall(self) -> None:
        commands = (
            [NFT, "add", "table", TABLE_FAMILY, TABLE_NAME],
            [NFT, "add", "set", TABLE_FAMILY, TABLE_NAME, SET_V4, "{", "type", "ipv4_addr", ";", "flags", "timeout", ";", "}"],
            [NFT, "add", "set", TABLE_FAMILY, TABLE_NAME, SET_V6, "{", "type", "ipv6_addr", ";", "flags", "timeout", ";", "}"],
            [NFT, "add", "chain", TABLE_FAMILY, TABLE_NAME, CHAIN_NAME, "{", "type", "filter", "hook", "input", "priority", "-10", ";", "policy", "accept", ";", "}"],
            [NFT, "add", "rule", TABLE_FAMILY, TABLE_NAME, CHAIN_NAME, "ip", "saddr", "@"+SET_V4, "counter", "drop", "comment", "edgewatch-auto-block-v4"],
            [NFT, "add", "rule", TABLE_FAMILY, TABLE_NAME, CHAIN_NAME, "ip6", "saddr", "@"+SET_V6, "counter", "drop", "comment", "edgewatch-auto-block-v6"],
        )
        # Table, set, and chain creation tolerate existing objects. Rule addition appends.
        for command in commands[:-2]:
            code, _out, err = self.runner(command, 8.0)
            if code not in (0, 1) or (code == 1 and "File exists" not in err):
                raise RuntimeError(f"nftables initialization failed: {err or 'unknown error'}")

        code, listing, err = self.runner([NFT, "list", "chain", TABLE_FAMILY, TABLE_NAME, CHAIN_NAME], 8.0)
        if code:
            raise RuntimeError(f"Cannot inspect EdgeWatch input chain: {err}")
        rules = {re.sub(r"counter packets \d+ bytes \d+", "counter", line.strip())
                 for line in listing.splitlines()}
        for command in commands[-2:]:
            expected = " ".join(command[6:-1]) + ' "' + command[-1] + '"'
            if expected in rules:
                continue
            code, _, err = self.runner(command, 8.0)
            if code:
                raise RuntimeError(f"Cannot install EdgeWatch drop rule: {err}")

    def _nft_add(self, ip: str, seconds: int) -> bool:
        parsed = ipaddress.ip_address(ip)
        set_name = SET_V4 if parsed.version == 4 else SET_V6
        code, _out, err = self.runner([
            NFT, "add", "element", TABLE_FAMILY, TABLE_NAME, set_name,
            "{", ip, "timeout", f"{seconds}s", "}",
        ], 8.0)
        if code == 0:
            return True
        # Replace an existing element so an extended block gets a fresh timeout.
        self.runner([NFT, "delete", "element", TABLE_FAMILY, TABLE_NAME, set_name, "{", ip, "}"], 8.0)
        code, _out, err = self.runner([
            NFT, "add", "element", TABLE_FAMILY, TABLE_NAME, set_name,
            "{", ip, "timeout", f"{seconds}s", "}",
        ], 8.0)
        if code != 0:
            raise RuntimeError(f"nftables block failed: {err or 'unknown error'}")
        return True

    def _nft_delete(self, ip: str) -> None:
        parsed = ipaddress.ip_address(ip)
        set_name = SET_V4 if parsed.version == 4 else SET_V6
        code, _out, err = self.runner([NFT, "delete", "element", TABLE_FAMILY, TABLE_NAME, set_name, "{", ip, "}"], 8.0)
        if code not in (0, 1):
            raise RuntimeError(f"nftables unblock failed: {err or 'unknown error'}")

    def _audit(self, connection, now: int, event_type: str, ip: str, rule_id: str, detail: str, actor: str) -> None:
        connection.execute(
            "INSERT INTO audit_events(ts,event_type,ip,rule_id,detail,actor) VALUES(?,?,?,?,?,?)",
            (now, event_type, ip, rule_id, _text(detail, 1000), _text(actor, 254)),
        )

    def expire(self, now: int | None = None) -> int:
        now = int(now or time.time())
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT id,ip,rule_id FROM blocks WHERE active=1 AND expires_at IS NOT NULL AND expires_at<=?", (now,)
            ).fetchall()
            for row in rows:
                # nftables timed elements expire in-kernel. Detection-only storage must
                # never invoke the privileged firewall path during collector cycles.
                if self.firewall_enabled:
                    self._nft_delete(str(row["ip"]))
                connection.execute("UPDATE blocks SET active=0 WHERE id=?", (row["id"],))
                self._audit(connection, now, "block_expired", str(row["ip"]), str(row["rule_id"]), "Temporary block expired", "system")
            connection.execute("DELETE FROM exceptions WHERE expires_at IS NOT NULL AND expires_at<=?", (now,))
            connection.execute("DELETE FROM observed_events WHERE ts<?", (now - 86400,))
            connection.commit()
        return len(rows)

    def is_excepted(self, ip: str, now: int) -> bool:
        with self.connect() as connection:
            row = connection.execute("SELECT expires_at FROM exceptions WHERE ip=?", (ip,)).fetchone()
        return bool(row and (row["expires_at"] is None or int(row["expires_at"]) > now))

    def block(self, *, ip: str, rule_id: str, category: str, reason: str, seconds: int | None, source: str, actor: str, now: int | None = None) -> dict[str, Any]:
        now = int(now or time.time())
        ip = _validate_ip(ip)
        if protected(ip):
            raise ValueError("Protected management or proxy infrastructure address")
        if source not in {"automatic", "manual"}:
            raise ValueError("Invalid block source")
        seconds = None if seconds is None else max(60, min(MAX_BLOCK_SECONDS, int(seconds)))
        expires_at = None if seconds is None else now + seconds
        if self.is_excepted(ip, now):
            raise ValueError("IP is currently allowed by an exception")
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            self.ensure_firewall()
            existing = connection.execute("SELECT * FROM blocks WHERE ip=? AND active=1", (ip,)).fetchone()
            if existing and source == "automatic":
                previous_expiry = existing["expires_at"]
                expires_at = None if previous_expiry is None else max(expires_at or 0, previous_expiry)
            nft_seconds = MAX_BLOCK_SECONDS if expires_at is None else max(60, expires_at - now)
            self._nft_add(ip, nft_seconds)
            if existing:
                connection.execute(
                    "UPDATE blocks SET rule_id=?,category=?,reason=?,expires_at=?,occurrence_count=occurrence_count+1,last_seen_at=?,nft_applied=1 WHERE id=?",
                    (rule_id, category, reason, expires_at, now, existing["id"]),
                )
                block_id = existing["id"]
                event_type = "block_extended"
            else:
                cursor = connection.execute(
                    """INSERT INTO blocks(ip,rule_id,category,reason,source,created_at,expires_at,active,actor,occurrence_count,last_seen_at,nft_applied)
                       VALUES(?,?,?,?,?,?,?,1,?,1,?,1)""",
                    (ip, rule_id, category, reason, source, now, expires_at, actor, now),
                )
                block_id = cursor.lastrowid
                event_type = "blocked"
            receipt = reason
            if source == "automatic":
                decision = connection.execute(
                    "SELECT reputation_changed_decision, reputation_changed_duration FROM intelligent_decisions "
                    "WHERE evaluated_at=? AND source_ip=? AND policy_id=? AND human_readable_summary=? "
                    "ORDER BY rowid DESC LIMIT 1", (now, ip, rule_id, reason)
                ).fetchone()
                if decision and decision[0]:
                    receipt += " Reputation contributed to the block decision."
                if decision and decision[1]:
                    receipt += " Reputation extended the duration."
            receipt += time.strftime(" Expires %Y-%m-%d %H:%M UTC.", time.gmtime(expires_at)) if expires_at else " No expiry."
            self._audit(connection, now, event_type, ip, rule_id, receipt, actor)
            row = connection.execute("SELECT * FROM blocks WHERE id=?", (block_id,)).fetchone()
            connection.commit()
        return dict(row)

    def allow(self, *, ip: str, actor: str, allow_seconds: int | None = None, reason: str = "Administrator override", now: int | None = None) -> dict[str, Any]:
        now = int(now or time.time())
        ip = _validate_ip(ip)
        expires_at = None if allow_seconds is None else now + max(60, min(MAX_BLOCK_SECONDS, int(allow_seconds)))
        self._nft_delete(ip)
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("UPDATE blocks SET active=0 WHERE ip=? AND active=1", (ip,))
            connection.execute(
                "INSERT INTO exceptions(ip,created_at,expires_at,actor,reason) VALUES(?,?,?,?,?) ON CONFLICT(ip) DO UPDATE SET created_at=excluded.created_at,expires_at=excluded.expires_at,actor=excluded.actor,reason=excluded.reason",
                (ip, now, expires_at, actor, _text(reason, 500)),
            )
            self._audit(connection, now, "allowed", ip, "", reason, actor)
            connection.commit()
        return {"ip": ip, "created_at": now, "expires_at": expires_at, "actor": actor, "reason": reason}

    def unblock(self, *, ip: str, actor: str, reason: str = "Administrator unblock", now: int | None = None) -> dict[str, Any]:
        now = int(now or time.time())
        ip = _validate_ip(ip)
        self._nft_delete(ip)
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            cursor = connection.execute("UPDATE blocks SET active=0 WHERE ip=? AND active=1", (ip,))
            self._audit(connection, now, "unblocked", ip, "", reason, actor)
            connection.commit()
        return {"ip": ip, "active": False, "updated": int(cursor.rowcount), "actor": actor, "reason": reason}

    def remove_exception(self, *, ip: str, actor: str, reason: str = "Administrator removed allow exception", now: int | None = None) -> dict[str, Any]:
        now = int(now or time.time())
        ip = _validate_ip(ip)
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            cursor = connection.execute("DELETE FROM exceptions WHERE ip=?", (ip,))
            self._audit(connection, now, "allow_removed", ip, "", reason, actor)
            connection.commit()
        return {"ip": ip, "removed": int(cursor.rowcount), "actor": actor, "reason": reason}

    def update_policy(self, *, rule_id: str, enabled: bool, threshold: int, window_seconds: int, block_seconds: int, actor: str, now: int | None = None) -> dict[str, Any]:
        now = int(now or time.time())
        threshold = max(1, min(1000, int(threshold)))
        window_seconds = max(60, min(86400, int(window_seconds)))
        block_seconds = max(60, min(MAX_BLOCK_SECONDS, int(block_seconds)))
        with self.connect() as connection:
            cursor = connection.execute(
                "UPDATE policies SET enabled=?,threshold=?,window_seconds=?,block_seconds=?,updated_at=?,updated_by=? WHERE rule_id=?",
                (int(bool(enabled)), threshold, window_seconds, block_seconds, now, actor, rule_id),
            )
            if cursor.rowcount != 1:
                raise ValueError("Unknown protection policy")
            self._audit(connection, now, "policy_updated", "", rule_id, json.dumps({"enabled": enabled, "threshold": threshold, "window_seconds": window_seconds, "block_seconds": block_seconds}), actor)
            row = connection.execute("SELECT * FROM policies WHERE rule_id=?", (rule_id,)).fetchone()
            connection.commit()
        return dict(row)

    def status(self, now: int | None = None) -> dict[str, Any]:
        now = int(now or time.time())
        self.expire(now)
        with self.connect() as connection:
            policies = [dict(row) for row in connection.execute("SELECT * FROM policies ORDER BY name").fetchall()]
            blocks = [dict(row) for row in connection.execute("SELECT * FROM blocks ORDER BY active DESC, created_at DESC LIMIT 500").fetchall()]
            exceptions = [dict(row) for row in connection.execute("SELECT * FROM exceptions ORDER BY created_at DESC LIMIT 500").fetchall()]
            audit = [dict(row) for row in connection.execute("SELECT * FROM audit_events ORDER BY ts DESC,id DESC LIMIT 500").fetchall()]
        for row in policies:
            row["enabled"] = bool(row["enabled"])
        for row in blocks:
            row["active"] = bool(row["active"])
            row["nft_applied"] = bool(row["nft_applied"])
        return {"policies": policies, "blocks": blocks, "exceptions": exceptions, "audit": audit, "active_blocks": sum(1 for row in blocks if row["active"]), "now": now}


    def intelligent_config(self) -> dict[str, Any]:
        with self.connect() as connection:
            return load_intelligent_policy(connection).__dict__.copy()

    def update_intelligent_config(self, values: Mapping[str, Any], *, actor: str, now: int | None = None) -> dict[str, Any]:
        now = int(now or time.time())
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            policy = update_intelligent_policy(connection, values, actor, now)
            self._audit(connection, now, "intelligent_config_updated", "", "", json.dumps(policy.__dict__, sort_keys=True), actor)
            connection.commit()
        return policy.__dict__.copy()

    def recent_intelligent_decisions(self, *, limit: int = 50, before: int | None = None, filters: Mapping[str, Any] | None = None) -> dict[str, Any]:
        limit = max(1, min(100, int(limit)))
        filters = filters or {}
        clauses: list[str] = []
        params: list[Any] = []
        if before is not None:
            clauses.append("evaluated_at < ?")
            params.append(int(before))
        allowed = {
            "mode": ("enforcement_mode", {"disabled", "shadow", "enforce"}),
            "actual_action": ("actual_action", {"block", "none"}),
            "result": ("enforcement_result", {"applied", "not_applied_shadow", "not_eligible", "failed", "superseded"}),
        }
        for key, (column, values) in allowed.items():
            if key in filters and str(filters[key]) in values:
                clauses.append(f"{column} = ?")
                params.append(str(filters[key]))
        for key in ("reputation_changed_decision", "reputation_changed_duration", "provider_disagreement", "stale_reputation"):
            if key in filters:
                clauses.append(f"{key} = ?")
                params.append(int(bool(filters[key])))
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self.connect() as connection:
            rows = connection.execute(
                f"SELECT * FROM intelligent_decisions{where} ORDER BY evaluated_at DESC,decision_id DESC LIMIT ?",  # nosec B608: fixed SQL fragments; values are bound separately
                (*params, limit + 1),
            ).fetchall()
        items = [decode_decision(row) for row in rows[:limit]]
        return {"items": items, "next_cursor": items[-1]["evaluated_at"] if len(rows) > limit and items else None, "limit": limit}

    def intelligent_decision_detail(self, decision_id: str) -> dict[str, Any] | None:
        safe = _text(decision_id, 64)
        with self.connect() as connection:
            row = connection.execute("SELECT * FROM intelligent_decisions WHERE decision_id=?", (safe,)).fetchone()
            if row is None:
                return None
            evidence = [dict(item) for item in connection.execute("SELECT evidence_type,source_name,verdict,risk,confidence,evidence_age,reason_code,summary FROM decision_evidence WHERE decision_id=? ORDER BY id", (safe,)).fetchall()]
            adjustments = [dict(item) for item in connection.execute("SELECT original_expires_at,revised_expires_at,original_duration,revised_duration,reason,created_at FROM block_duration_adjustments WHERE decision_id=? ORDER BY created_at", (safe,)).fetchall()]
        result = decode_decision(row)
        result["evidence"] = evidence
        result["duration_adjustments"] = adjustments
        return result

    def active_block_detail(self, ip: str, now: int | None = None) -> dict[str, Any] | None:
        now = int(now or time.time())
        ip = _validate_ip(ip)
        with self.connect() as connection:
            block = connection.execute("SELECT * FROM blocks WHERE ip=? ORDER BY active DESC,created_at DESC LIMIT 1", (ip,)).fetchone()
            if block is None:
                return None
            events = [dict(row) for row in connection.execute("SELECT ts,rule_id,category,path,status FROM observed_events WHERE ip=? ORDER BY ts DESC LIMIT 100", (ip,)).fetchall()]
            audit = [dict(row) for row in connection.execute("SELECT ts,event_type,rule_id,detail,actor FROM audit_events WHERE ip=? ORDER BY ts DESC,id DESC LIMIT 100", (ip,)).fetchall()]
            decision = connection.execute("SELECT * FROM intelligent_decisions WHERE source_ip=? ORDER BY evaluated_at DESC,decision_id DESC LIMIT 1", (ip,)).fetchone()
            exception = connection.execute("SELECT * FROM exceptions WHERE ip=?", (ip,)).fetchone()
        result = dict(block)
        result["active"] = bool(result["active"])
        result["address_family"] = "IPv6" if ":" in ip else "IPv4"
        result["remaining_seconds"] = None if result["expires_at"] is None else max(0, int(result["expires_at"]) - now)
        result["related_events"] = events
        result["audit_history"] = audit
        result["decision"] = decode_decision(decision) if decision is not None else None
        result["allow_exception"] = dict(exception) if exception is not None else None
        result["reputation"] = self._cached_reputation(ip, now)
        return result

    def _cached_reputation(self, ip: str, now: int) -> dict[str, Any] | None:
        if not self.reputation_path.exists():
            return None
        try:
            uri = f"file:{self.reputation_path}?mode=ro"
            connection = sqlite3.connect(uri, uri=True, timeout=0.25)
            connection.row_factory = sqlite3.Row
            row = connection.execute(
                "SELECT ip,score,reputation_risk,verdict,summary,provider_count,malicious_count,suspicious_count,error_count,last_checked,security_relevance,enforcement_eligible,eligibility_reason FROM reputation_ips WHERE ip=?",
                (ip,),
            ).fetchone()
            connection.close()
            return dict(row) if row is not None else None
        except (OSError, sqlite3.Error):
            return None

    def process_activities(self, activities: Iterable[object], now: int | None = None, *, block_callback=None) -> list[dict[str, Any]]:
        now = int(now or time.time())
        self.expire(now)
        actions: list[dict[str, Any]] = []
        blocker = block_callback or self.block
        with self.connect() as connection:
            policy_rows = connection.execute("SELECT * FROM policies WHERE enabled=1").fetchall()
            policies = {str(row["rule_id"]): dict(row) for row in policy_rows}
        for value in activities:
            if not isinstance(value, Mapping):
                continue
            threat = value.get("threat")
            if not isinstance(threat, Mapping):
                continue
            observed = threat.get("observed") if isinstance(threat.get("observed"), Mapping) else {}
            try:
                ip = _validate_ip(observed.get("ip"))
            except ValueError:
                continue
            if protected(ip) or value.get("direct_peer") is False:
                continue
            ts = int(observed.get("observed_ts") or 0)
            if ts <= 0 or ts < now - 86400 or ts > now + 300 or self.is_excepted(ip, now):
                continue
            rules = [str(item) for item in threat.get("rule_ids", []) if str(item) in policies]
            for rule_id in rules:
                policy = policies[rule_id]
                event_key = hashlib.sha256(f"{ip}|{observed.get('host','')}|{ts}|{rule_id}|{observed.get('path','')}".encode()).hexdigest()
                with self.connect() as connection:
                    connection.execute("BEGIN IMMEDIATE")
                    cursor = connection.execute(
                        "INSERT OR IGNORE INTO observed_events(event_key,ts,ip,rule_id,category,path,status) VALUES(?,?,?,?,?,?,?)",
                        (event_key, ts, ip, rule_id, _text(threat.get("category"), 160), _text(observed.get("path"), 500), observed.get("status")),
                    )
                    inserted = cursor.rowcount == 1
                    count = connection.execute(
                        "SELECT COUNT(*) FROM observed_events WHERE rule_id=? AND ip=? AND ts>=?",
                        (rule_id, ip, now - int(policy["window_seconds"])),
                    ).fetchone()[0]
                    connection.commit()
                if not inserted:
                    continue
                threshold_met = count >= int(policy["threshold"])
                category = _text(threat.get("category"), 160)
                severity = "confirmed" if threshold_met and int(policy["threshold"]) == 1 else "likely_malicious" if threshold_met else "suspicious"
                local_risk = 85 if severity == "confirmed" else 65 if severity == "likely_malicious" else min(60, 30 + count * 10)
                with self.connect() as connection:
                    ib_policy = load_intelligent_policy(connection)
                    repeat_count = int(connection.execute(
                        "SELECT COUNT(*) FROM blocks WHERE ip=? AND source='automatic' AND created_at>=?",
                        (ip, now - 30 * 86400),
                    ).fetchone()[0])
                cached = self._cached_reputation(ip, now)
                decision = evaluate_intelligent(
                    ip=ip, event_key=event_key, policy_id=rule_id, service_id=_text(observed.get("service_id") or observed.get("service") or "http", 160),
                    local_risk=local_risk, local_severity=severity, base_seconds=int(policy["block_seconds"]),
                    threshold_met=threshold_met, summary=cached, repeat_count=repeat_count, policy=ib_policy, now=now,
                )
                with self.connect() as connection:
                    connection.execute("BEGIN IMMEDIATE")
                    store_decision(connection, decision)
                    self._audit(connection, now, "intelligent_decision", ip, rule_id, decision.human_readable_summary, "EdgeWatch decision engine")
                    connection.commit()
                if decision.actual_action != "block":
                    continue
                try:
                    request = {
                        "ip": ip, "rule_id": rule_id, "category": category,
                        "reason": decision.human_readable_summary,
                        "block_seconds": int(decision.actual_duration or policy["block_seconds"]),
                        "source": "automatic", "now": now, "decision_id": decision.decision_id,
                    }
                    if block_callback is None:
                        row = blocker(
                            ip=ip, rule_id=rule_id, category=category, reason=request["reason"],
                            seconds=request["block_seconds"], source="automatic", actor="EdgeWatch decision engine", now=now,
                        )
                    else:
                        row = blocker(request)
                    row = dict(row)
                    row["decision_id"] = decision.decision_id
                    actions.append(row)
                except (RuntimeError, ValueError) as exc:
                    with self.connect() as connection:
                        connection.execute("UPDATE intelligent_decisions SET enforcement_result='failed',actual_action='none',actual_duration=NULL WHERE decision_id=?", (decision.decision_id,))
                        self._audit(connection, now, "enforcement_failed", ip, rule_id, str(exc), "EdgeWatch decision engine")
                        connection.commit()
                    continue
        return actions

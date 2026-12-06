"""Socket-activated, read-only process attribution helper for EdgeWatch R9."""

from __future__ import annotations

import json
import logging
import os
import re
import subprocess  # nosec B404: fixed allowlisted diagnostic command
import sys
from collections.abc import Mapping
from typing import Any

from .flow_intelligence import enrich_socket_flow, normalize_ip
from .parsers import SocketFlow, parse_ss_connections

LOG = logging.getLogger("edgewatch.attribution_helper")
MAX_REQUEST = 65_536
MAX_RESPONSE = 262_144
MAX_SELECTORS = 256
ALLOWED_PROTOCOLS = {"tcp", "udp"}
COOKIE_RE = re.compile(r"^[0-9a-fA-F]{0,32}$")


def _port(value: object) -> int:
    try:
        port = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("Socket port is invalid") from exc
    if not 0 < port <= 65535:
        raise ValueError("Socket port is outside the supported range")
    return port


def _selector(value: object) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError("Socket selector must be an object")
    allowed = {
        "protocol",
        "local_address",
        "local_port",
        "remote_address",
        "remote_port",
        "socket_inode",
        "socket_cookie",
    }
    if set(value) - allowed:
        raise ValueError("Socket selector contains unsupported fields")
    protocol = str(value.get("protocol") or "tcp").lower()
    if protocol not in ALLOWED_PROTOCOLS:
        raise ValueError("Socket protocol is unsupported")
    local_address = normalize_ip(value.get("local_address"))
    remote_address = normalize_ip(value.get("remote_address"))
    if not local_address or not remote_address or len(local_address) > 64 or len(remote_address) > 64:
        raise ValueError("Socket address is invalid")
    inode = value.get("socket_inode")
    if inode is not None:
        try:
            inode = int(inode)
        except (TypeError, ValueError) as exc:
            raise ValueError("Socket inode is invalid") from exc
        if inode <= 0 or inode > 2**63 - 1:
            raise ValueError("Socket inode is outside the supported range")
    cookie = str(value.get("socket_cookie") or "")
    if not COOKIE_RE.fullmatch(cookie):
        raise ValueError("Socket cookie is invalid")
    return {
        "protocol": protocol,
        "local_address": local_address,
        "local_port": _port(value.get("local_port")),
        "remote_address": remote_address,
        "remote_port": _port(value.get("remote_port")),
        "socket_inode": inode,
        "socket_cookie": cookie.lower(),
    }


def _run_ss(protocol: str) -> list[SocketFlow]:
    mode = "-t" if protocol == "tcp" else "-u"
    args = ["ss", "-H", mode, "-n", "-p", "-e", "state", "established"]
    env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }
    try:
        result = subprocess.run(  # nosec B603
            args,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=4.0,
            check=False,
            env=env,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"ss failed: {exc}") from exc
    if result.returncode != 0:
        raise RuntimeError(f"ss failed: {result.stderr[:240]}")
    return parse_ss_connections(result.stdout)


def _matches(flow: SocketFlow, selector: Mapping[str, Any]) -> bool:
    if flow.protocol != selector["protocol"]:
        return False
    if normalize_ip(flow.local_host) != selector["local_address"] or int(flow.local_port) != selector["local_port"]:
        return False
    if normalize_ip(flow.remote_host) != selector["remote_address"] or int(flow.remote_port) != selector["remote_port"]:
        return False
    if selector.get("socket_inode") and flow.inode and int(flow.inode) != int(selector["socket_inode"]):
        return False
    return not (selector.get("socket_cookie") and flow.socket_cookie and flow.socket_cookie.lower() != selector["socket_cookie"])


def _public_process(flow: SocketFlow) -> dict[str, Any]:
    return {
        "name": flow.process,
        "pid": flow.pid,
        "process_start_time": flow.process_start_time,
        "uid": flow.uid,
        "username": flow.username,
        "executable": flow.executable,
        "cgroup": flow.cgroup,
        "systemd_unit": flow.systemd_unit,
        "socket_inode": flow.inode,
        "socket_cookie": flow.socket_cookie,
        "file_descriptor": flow.fd,
        "network_namespace": flow.netns,
        "container_runtime": flow.container_runtime,
        "container_id": flow.container_id,
        "container_name": flow.container_name,
    }


def handle_request(request: Mapping[str, Any]) -> dict[str, Any]:
    if set(request) - {"action", "sockets"}:
        raise ValueError("Request contains unsupported fields")
    action = str(request.get("action") or "")
    if action == "self-test":
        return {"ok": True, "helper": "edgewatch-attribution", "mode": "read-only"}
    if action != "attribute-batch":
        raise ValueError("Unsupported attribution action")
    raw = request.get("sockets")
    if not isinstance(raw, list) or not raw or len(raw) > MAX_SELECTORS:
        raise ValueError("Socket selector count is invalid")
    selectors = [_selector(item) for item in raw]
    flows_by_protocol = {protocol: _run_ss(protocol) for protocol in sorted({item["protocol"] for item in selectors})}
    results: list[dict[str, Any]] = []
    for item in selectors:
        candidates = [flow for flow in flows_by_protocol[item["protocol"]] if _matches(flow, item)]
        if not candidates:
            results.append({"matched": False, "failure_reason": "socket_closed"})
            continue
        # Inode and cookie selectors should produce one row. If they do not,
        # preserve unknown rather than selecting an arbitrary process.
        if len(candidates) > 1 and not item.get("socket_inode") and not item.get("socket_cookie"):
            results.append({"matched": False, "failure_reason": "inode_not_found"})
            continue
        flow = candidates[0]
        enriched, failure = enrich_socket_flow(flow)
        if failure and not enriched.process:
            results.append({"matched": False, "failure_reason": failure})
            continue
        results.append({"matched": True, "process": _public_process(enriched), "failure_reason": failure})
    return {"ok": True, "results": results}


def main() -> int:
    logging.basicConfig(level=os.environ.get("EDGEWATCH_LOG_LEVEL", "INFO"))
    raw = sys.stdin.buffer.readline(MAX_REQUEST + 1)
    if not raw or len(raw) > MAX_REQUEST or not raw.endswith(b"\n"):
        response: dict[str, Any] = {"ok": False, "reason": "parser_failure", "error": "Attribution request is invalid"}
    else:
        try:
            decoded = json.loads(raw)
            if not isinstance(decoded, Mapping):
                raise ValueError("Attribution request must be an object")
            response = handle_request(decoded)
        except PermissionError as exc:
            response = {"ok": False, "reason": "permission_denied", "error": str(exc)[:240]}
        except (ValueError, RuntimeError, OSError) as exc:
            LOG.warning("Attribution request failed: %s", exc)
            response = {"ok": False, "reason": "parser_failure", "error": str(exc)[:240]}
    encoded = json.dumps(response, separators=(",", ":")).encode("utf-8") + b"\n"
    if len(encoded) > MAX_RESPONSE:
        encoded = b'{"ok":false,"reason":"parser_failure","error":"Attribution response exceeded limit"}\n'
    try:
        sys.stdout.buffer.write(encoded)
        sys.stdout.buffer.flush()
    except BrokenPipeError:
        try:
            null_fd = os.open(os.devnull, os.O_WRONLY)
            os.dup2(null_fd, sys.stdout.fileno())
            os.close(null_fd)
        except OSError:
            pass
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

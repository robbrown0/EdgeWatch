"""Client for the narrow EdgeWatch socket-attribution helper."""

from __future__ import annotations

import json
import socket
from collections.abc import Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

from .flow_intelligence import normalize_ip
from .parsers import SocketFlow

MAX_REQUEST = 65_536
MAX_RESPONSE = 262_144


class AttributionClientError(RuntimeError):
    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(detail or reason)
        self.reason = reason
        self.detail = detail[:240]


def selector(flow: SocketFlow) -> dict[str, Any]:
    return {
        "protocol": flow.protocol.lower(),
        "local_address": normalize_ip(flow.local_host),
        "local_port": int(flow.local_port),
        "remote_address": normalize_ip(flow.remote_host),
        "remote_port": int(flow.remote_port),
        "socket_inode": flow.inode,
        "socket_cookie": flow.socket_cookie,
    }


def request_attribution(
    flows: Sequence[SocketFlow],
    *,
    socket_path: str | Path = "/run/edgewatch-attribution.sock",
    timeout: float = 8.0,
) -> list[dict[str, Any]]:
    selected = list(flows)[:256]
    payload = {"action": "attribute-batch", "sockets": [selector(flow) for flow in selected]}
    encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8") + b"\n"
    if len(encoded) > MAX_REQUEST:
        raise AttributionClientError("parser_failure", "Attribution request is too large")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(max(0.2, min(float(timeout), 10.0)))
            client.connect(str(socket_path))
            client.sendall(encoded)
            response = bytearray()
            while len(response) <= MAX_RESPONSE:
                chunk = client.recv(16_384)
                if not chunk:
                    break
                response.extend(chunk)
                if b"\n" in chunk:
                    break
    except FileNotFoundError as exc:
        raise AttributionClientError("helper_unavailable", str(exc)) from exc
    except PermissionError as exc:
        raise AttributionClientError("permission_denied", str(exc)) from exc
    except TimeoutError as exc:
        raise AttributionClientError("helper_rate_limited", str(exc)) from exc
    except OSError as exc:
        reason = "helper_rate_limited" if getattr(exc, "errno", None) in {11, 24, 105} else "helper_unavailable"
        raise AttributionClientError(reason, str(exc)) from exc
    if len(response) > MAX_RESPONSE:
        raise AttributionClientError("parser_failure", "Attribution response is too large")
    try:
        decoded = json.loads(bytes(response).split(b"\n", 1)[0] or b"{}")
    except (ValueError, UnicodeDecodeError) as exc:
        raise AttributionClientError("parser_failure", "Attribution helper returned invalid JSON") from exc
    if not isinstance(decoded, Mapping) or not decoded.get("ok"):
        reason = str(decoded.get("reason") or "helper_unavailable") if isinstance(decoded, Mapping) else "helper_unavailable"
        raise AttributionClientError(reason, str(decoded.get("error") or "Attribution helper failed") if isinstance(decoded, Mapping) else "Attribution helper failed")
    results = decoded.get("results")
    if not isinstance(results, list):
        raise AttributionClientError("parser_failure", "Attribution helper omitted results")
    return [dict(item) for item in results if isinstance(item, Mapping)]


def apply_attribution(flow: SocketFlow, result: Mapping[str, Any]) -> tuple[SocketFlow, str]:
    if not result.get("matched"):
        return flow, str(result.get("failure_reason") or "inode_not_found")[:80]
    metadata = result.get("process") if isinstance(result.get("process"), Mapping) else {}
    return (
        replace(
            flow,
            process=str(metadata.get("name") or flow.process)[:80],
            pid=int(metadata["pid"]) if metadata.get("pid") is not None else flow.pid,
            fd=int(metadata["file_descriptor"]) if metadata.get("file_descriptor") is not None else flow.fd,
            uid=int(metadata["uid"]) if metadata.get("uid") is not None else flow.uid,
            inode=int(metadata["socket_inode"]) if metadata.get("socket_inode") is not None else flow.inode,
            socket_cookie=str(metadata.get("socket_cookie") or flow.socket_cookie)[:64],
            cgroup=str(metadata.get("cgroup") or flow.cgroup)[:512],
            netns=str(metadata.get("network_namespace") or flow.netns)[:80],
            process_start_time=int(metadata["process_start_time"]) if metadata.get("process_start_time") is not None else flow.process_start_time,
            username=str(metadata.get("username") or flow.username)[:160],
            executable=str(metadata.get("executable") or flow.executable)[:160],
            systemd_unit=str(metadata.get("systemd_unit") or flow.systemd_unit)[:240],
            container_runtime=str(metadata.get("container_runtime") or flow.container_runtime)[:40],
            container_id=str(metadata.get("container_id") or flow.container_id)[:128],
            container_name=str(metadata.get("container_name") or flow.container_name)[:160],
        ),
        "",
    )

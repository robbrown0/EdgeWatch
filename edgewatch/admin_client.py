from __future__ import annotations

import json
import socket
from collections.abc import Mapping
from pathlib import Path
from typing import Any

DEFAULT_SOCKET_PATH = Path("/run/edgewatch-admin.sock")
MAX_REQUEST_BYTES = 196_608
MAX_RESPONSE_BYTES = 2_097_152
RECV_CHUNK_BYTES = 16_384
DEFAULT_TIMEOUT_SECONDS = 12.0


class AdminHelperError(RuntimeError):
    """Raised when the privileged administration helper cannot complete a request."""


class AdminHelperResponseTooLarge(AdminHelperError):
    """Raised after an oversized response has been drained from the socket."""


def request_admin_helper(
    payload: Mapping[str, object],
    socket_path: str | Path = DEFAULT_SOCKET_PATH,
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    encoded = json.dumps(dict(payload), separators=(",", ":")).encode("utf-8") + b"\n"
    if len(encoded) > MAX_REQUEST_BYTES:
        raise AdminHelperError("Administrative request is too large")

    response = bytearray()
    oversized = False
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(timeout)
            client.connect(str(socket_path))
            client.sendall(encoded)
            while True:
                chunk = client.recv(RECV_CHUNK_BYTES)
                if not chunk:
                    break
                if not oversized:
                    remaining = MAX_RESPONSE_BYTES + 1 - len(response)
                    response.extend(chunk[: max(0, remaining)])
                    oversized = len(response) > MAX_RESPONSE_BYTES
                # Keep draining to the message boundary even after the local
                # ceiling is exceeded. Closing early causes a helper-side
                # BrokenPipeError and a failed transient systemd unit.
                if b"\n" in chunk:
                    break
    except OSError as exc:
        raise AdminHelperError("Administrative helper is unavailable") from exc

    if oversized:
        raise AdminHelperResponseTooLarge("Administrative helper response is too large")

    line = bytes(response).split(b"\n", 1)[0]
    try:
        decoded = json.loads(line or b"{}")
    except (ValueError, UnicodeDecodeError) as exc:
        raise AdminHelperError("Administrative helper returned an invalid response") from exc
    if not isinstance(decoded, dict):
        raise AdminHelperError("Administrative helper returned an invalid response")
    if not decoded.get("ok"):
        raise AdminHelperError(str(decoded.get("error") or "Administrative operation failed"))
    return decoded

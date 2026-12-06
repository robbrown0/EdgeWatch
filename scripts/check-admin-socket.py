#!/usr/bin/env python3
from __future__ import annotations

import argparse
from pathlib import Path

from edgewatch.admin_client import request_admin_helper


def request(socket_path: Path, payload: dict[str, object]) -> dict[str, object]:
    return request_admin_helper(payload, socket_path)


def check(socket_path: Path) -> dict[str, object]:
    status = request(socket_path, {"action": "status"})
    if "secret_status" not in status:
        raise RuntimeError("admin helper status validation failed")
    preflight = request(socket_path, {"action": "protection-preflight"})
    if preflight.get("backend") != "nftables" or preflight.get("netlink_available") is not True:
        raise RuntimeError("admin helper nftables preflight validation failed")
    return {"status": status, "preflight": preflight}


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate the EdgeWatch admin socket")
    parser.add_argument("--socket", type=Path, default=Path("/run/edgewatch-admin.sock"))
    args = parser.parse_args()
    check(args.socket)
    print("EdgeWatch admin helper status and nftables preflight validation passed.")


if __name__ == "__main__":
    main()

"""Read-only RackNerd ctrl usage reporting."""
import ipaddress
import json
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

CREDENTIAL_PATH = Path("/etc/edgewatch/racknerd-api.json")
ENDPOINT = "https://ctrl.racknerd.com/api/client/command.php"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch_racknerd_transfer() -> dict[str, object]:
    result = {"ok": False, "configured": True, "source": "racknerd_api"}
    try:
        credentials = json.loads(CREDENTIAL_PATH.read_text())
        data = urllib.parse.urlencode({
            "key": credentials["api_key"],
            "hash": credentials["api_hash"],
            "action": "info",
            "rdtype": "json",
            "bw": "1",
            "ipaddr": "1",
            "status": "1",
        }).encode()
        request = urllib.request.Request(ENDPOINT, data=data, headers={
            "Accept": "application/json", "User-Agent": "EdgeWatch/0.6.1",
        })
        with urllib.request.build_opener(_NoRedirect()).open(request, timeout=5) as response:
            payload = json.loads(response.read(65536))
        if payload.get("status") != "success":
            return {**result, "status": "provider rejected request"}

        quota, used, free = (int(value) for value in payload["bw"].split(",")[:3])
        if quota <= 0 or used < 0:
            return {**result, "status": "invalid bandwidth counters"}
        assigned_ips = []
        for field in ("ipaddr", "ipaddress"):
            value = payload.get(field)
            values = (value.replace(",", " ").split() if isinstance(value, str)
                      else value if isinstance(value, list) else [])
            for item in values:
                try:
                    address = ipaddress.ip_address(item)
                except (TypeError, ValueError):
                    continue
                if address.is_global and str(address) not in assigned_ips:
                    assigned_ips.append(str(address))
        vm_state = payload.get("vmstat")
        return {
            **result, "ok": True, "status": "available",
            "used_bytes": used, "quota_bytes": quota,
            "used_gb": used / 1_000_000_000,
            "quota_gb": quota / 1_000_000_000,
            "assigned_ips": assigned_ips,
            "vm_state": vm_state if vm_state in ("online", "offline") else None,
        }
    except urllib.error.HTTPError as exc:
        return {**result, "status": f"HTTP {exc.code}"}
    except Exception:
        return {**result, "status": "usage unavailable"}

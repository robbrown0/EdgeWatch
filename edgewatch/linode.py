from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Any

from .config import LinodeConfig

API_BASE = "https://api.linode.com/v4"


def _get_json(
    path: str,
    token: str,
    timeout: float = 6.0,
) -> tuple[int, dict[str, Any]]:
    request = urllib.request.Request(
        f"{API_BASE}{path}",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "User-Agent": "EdgeWatch/0.6.0",
            "Connection": "close",
        },
        method="GET",
    )

    # API_BASE is a fixed HTTPS endpoint.
    with urllib.request.urlopen(request, timeout=timeout) as response:  # nosec B310
        payload = json.loads(
            response.read(2_000_000).decode(
                "utf-8",
                errors="replace",
            )
        )
        return (
            int(response.status),
            payload if isinstance(payload, dict) else {},
        )


def _http_error_detail(exc: urllib.error.HTTPError) -> str:
    try:
        payload = json.loads(
            exc.read(65536).decode(
                "utf-8",
                errors="replace",
            )
        )
    except Exception:
        return str(exc.reason)

    errors = payload.get("errors") if isinstance(payload, dict) else None

    if not isinstance(errors, list):
        return str(exc.reason)

    reasons = [
        str(item.get("reason"))
        for item in errors
        if isinstance(item, dict) and item.get("reason")
    ]

    return "; ".join(reasons) or str(exc.reason)



def fetch_linode_transfer(
    token: str,
) -> dict[str, object]:
    """Fetch the account's current monthly network transfer usage."""

    if not token:
        return {
            "ok": False,
            "configured": False,
            "status": "API token missing",
        }

    started = time.monotonic()

    try:
        _status, payload = _get_json(
            "/account/transfer",
            token,
        )

        used_gb = float(payload.get("used") or 0.0)
        quota_gb = float(payload.get("quota") or 0.0)
        billable_gb = float(payload.get("billable") or 0.0)

        if used_gb < 0:
            raise ValueError("Linode transfer usage was negative")

        if quota_gb <= 0:
            raise ValueError("Linode transfer quota was missing or invalid")

        return {
            "ok": True,
            "configured": True,
            "status": "available",
            "used_gb": used_gb,
            "quota_gb": quota_gb,
            "billable_gb": billable_gb,
            "source": "linode_account_api",
            "latency_ms": round(
                (time.monotonic() - started) * 1000
            ),
        }

    except urllib.error.HTTPError as exc:
        return {
            "ok": False,
            "configured": True,
            "status": int(exc.code),
            "detail": _http_error_detail(exc)[:180],
            "latency_ms": round(
                (time.monotonic() - started) * 1000
            ),
        }

    except Exception as exc:
        return {
            "ok": False,
            "configured": True,
            "status": "failed",
            "detail": str(exc)[:180],
            "latency_ms": None,
        }


def _positive_int(value: object) -> int | None:
    try:
        parsed = int(value or 0)
    except (TypeError, ValueError):
        return None

    return parsed if parsed > 0 else None


def _firewall_devices_attached(
    config: LinodeConfig,
    token: str,
) -> tuple[bool, str, int | None]:
    """Check the firewall-centric device list for this attachment.

    Akamai documents the firewall devices endpoint as the authoritative
    way to inspect the services assigned to a firewall.  It covers both
    legacy Linode devices and the newer Linode Interface devices.
    """

    _status, payload = _get_json(
        (
            f"/networking/firewalls/{config.firewall_id}"
            "/devices?page_size=500"
        ),
        token,
    )

    rows = payload.get("data")

    if not isinstance(rows, list):
        rows = []

    for device in rows:
        if not isinstance(device, dict):
            continue

        entity = device.get("entity")

        if not isinstance(entity, dict):
            continue

        entity_type = str(entity.get("type") or "").lower()
        entity_id = _positive_int(entity.get("id"))

        if (
            entity_type == "linode"
            and entity_id == config.linode_id
        ):
            return True, "linode", None

        if entity_type != "linode_interface":
            continue

        parent = entity.get("parent_entity")
        parent_id = (
            _positive_int(parent.get("id"))
            if isinstance(parent, dict)
            else None
        )

        if parent_id == config.linode_id:
            return True, "linode_interface", entity_id

    return False, "firewall_devices", None


def _interface_firewall_attached(
    config: LinodeConfig,
    token: str,
) -> tuple[bool, str, int | None]:
    """Check firewalls assigned to the Linode's current interfaces."""

    _status, payload = _get_json(
        (
            f"/linode/instances/{config.linode_id}"
            "/interfaces?page_size=500"
        ),
        token,
    )

    interfaces = payload.get("interfaces")

    if not isinstance(interfaces, list):
        interfaces = payload.get("data")

    if not isinstance(interfaces, list):
        interfaces = []

    # Prefer default-route interfaces first.  Public Linode interfaces
    # normally have the default IPv4 and IPv6 routes.
    ordered_interfaces = sorted(
        (
            item
            for item in interfaces
            if isinstance(item, dict)
        ),
        key=lambda item: not bool(
            isinstance(item.get("default_route"), dict)
            and (
                item["default_route"].get("ipv4")
                or item["default_route"].get("ipv6")
            )
        ),
    )

    errors: list[Exception] = []
    completed_probe = False

    for interface in ordered_interfaces:
        interface_id = _positive_int(interface.get("id"))

        if interface_id is None:
            continue

        try:
            _fw_status, firewall_payload = _get_json(
                (
                    f"/linode/instances/{config.linode_id}"
                    f"/interfaces/{interface_id}/firewalls"
                    "?page_size=500"
                ),
                token,
            )
        except (
            urllib.error.HTTPError,
            urllib.error.URLError,
            TimeoutError,
            json.JSONDecodeError,
            OSError,
        ) as exc:
            errors.append(exc)
            continue

        completed_probe = True
        firewalls = firewall_payload.get("data")

        if not isinstance(firewalls, list):
            firewalls = []

        attached = any(
            isinstance(item, dict)
            and _positive_int(item.get("id"))
            == config.firewall_id
            for item in firewalls
        )

        if attached:
            return True, "linode_interface", interface_id

    if errors and ordered_interfaces and not completed_probe:
        raise errors[-1]

    return False, "linode_interface", None


def _legacy_firewall_attached(
    config: LinodeConfig,
    token: str,
) -> tuple[bool, str, int | None]:
    """Check the legacy Linode-level firewall assignment endpoint."""

    _status, payload = _get_json(
        (
            f"/linode/instances/{config.linode_id}"
            "/firewalls?page_size=500"
        ),
        token,
    )

    rows = payload.get("data")

    if not isinstance(rows, list):
        rows = []

    attached = any(
        isinstance(item, dict)
        and _positive_int(item.get("id"))
        == config.firewall_id
        for item in rows
    )

    return attached, "linode", None


def _firewall_attached(
    config: LinodeConfig,
    token: str,
) -> tuple[bool, str, int | None]:
    """Resolve attachment without making one failing API shape fatal.

    Linode Interface deployments and legacy configuration-profile
    deployments use different attachment endpoints.  Akamai has also
    returned server errors from the legacy Linode-level endpoint for
    Interface-based instances.  Probe the firewall device list first,
    then the interface and legacy views.  A successful confirmation wins;
    an error from one API shape is ignored when another supported view
    completes successfully.
    """

    successful: list[tuple[bool, str, int | None]] = []
    errors: list[Exception] = []

    for probe in (
        _firewall_devices_attached,
        _interface_firewall_attached,
        _legacy_firewall_attached,
    ):
        try:
            result = probe(config, token)
        except (
            urllib.error.HTTPError,
            urllib.error.URLError,
            TimeoutError,
            json.JSONDecodeError,
            OSError,
        ) as exc:
            errors.append(exc)
            continue

        successful.append(result)

        if result[0]:
            return result

    if successful:
        # The firewall-centric device endpoint is first and is the most
        # authoritative successful negative result.
        return successful[0]

    if errors:
        raise errors[-1]

    raise RuntimeError("No Linode firewall attachment probe completed")


def fetch_linode_firewall(
    config: LinodeConfig,
    token: str,
) -> dict[str, object]:
    if not config.enabled:
        return {
            "enabled": False,
            "configured": False,
            "ok": True,
            "status": "disabled",
        }

    if config.linode_id <= 0 or config.firewall_id <= 0:
        missing = (
            "linode_id"
            if config.linode_id <= 0
            else "firewall_id"
        )

        return {
            "enabled": True,
            "configured": False,
            "ok": False,
            "status": f"{missing} missing",
        }

    if not token:
        return {
            "enabled": True,
            "configured": False,
            "ok": False,
            "status": "API token missing",
        }

    started = time.monotonic()

    try:
        _status, firewall = _get_json(
            f"/networking/firewalls/{config.firewall_id}",
            token,
        )

        _rules_status, rules = _get_json(
            f"/networking/firewalls/{config.firewall_id}/rules",
            token,
        )

        attached, attachment_type, interface_id = (
            _firewall_attached(config, token)
        )

        inbound = (
            rules.get("inbound")
            if isinstance(rules.get("inbound"), list)
            else []
        )

        outbound = (
            rules.get("outbound")
            if isinstance(rules.get("outbound"), list)
            else []
        )

        inbound_policy = str(
            rules.get("inbound_policy") or ""
        ).upper()

        outbound_policy = str(
            rules.get("outbound_policy") or ""
        ).upper()

        status = str(
            firewall.get("status") or "unknown"
        ).lower()

        ok = (
            status == "enabled"
            and attached
            and (
                not config.require_inbound_drop
                or inbound_policy == "DROP"
            )
        )

        inbound_rows: list[dict[str, object]] = []

        for rule in inbound[:25]:
            if not isinstance(rule, dict):
                continue

            inbound_rows.append(
                {
                    "label": str(
                        rule.get("label") or "Unnamed rule"
                    ),
                    "action": str(
                        rule.get("action") or ""
                    ).upper(),
                    "protocol": str(
                        rule.get("protocol") or ""
                    ).upper(),
                    "ports": str(
                        rule.get("ports") or "all"
                    ),
                    "addresses": rule.get("addresses") or {},
                }
            )

        return {
            "enabled": True,
            "configured": True,
            "ok": ok,
            "id": config.firewall_id,
            "linode_id": config.linode_id,
            "label": str(
                firewall.get("label")
                or f"Firewall {config.firewall_id}"
            ),
            "status": status,
            "attached": attached,
            "attachment_type": attachment_type,
            "interface_id": interface_id,
            "inbound_policy": inbound_policy,
            "outbound_policy": outbound_policy,
            "inbound_rules": inbound_rows,
            "inbound_rule_count": len(inbound),
            "outbound_rule_count": len(outbound),
            "latency_ms": round(
                (time.monotonic() - started) * 1000
            ),
        }

    except urllib.error.HTTPError as exc:
        detail = _http_error_detail(exc)

        return {
            "enabled": True,
            "configured": True,
            "ok": False,
            "status": int(exc.code),
            "detail": detail[:180],
            "latency_ms": round(
                (time.monotonic() - started) * 1000
            ),
        }

    except Exception as exc:
        return {
            "enabled": True,
            "configured": True,
            "ok": False,
            "status": "failed",
            "detail": str(exc)[:180],
            "latency_ms": None,
        }

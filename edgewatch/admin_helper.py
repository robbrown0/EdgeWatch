from __future__ import annotations

import argparse
import json
import logging
import os
import re
import shutil
import socket
import sqlite3
import stat
import subprocess  # nosec B404
import sys
import tempfile
import time
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import urlopen

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    import tomli as tomllib

from . import __version__
from .admin_client import MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES
from .config import load_config, load_secrets
from .flow_storage import FlowStorage
from .notifications import NotificationManager
from .protection import ProtectionStorage
from .reputation import PROVIDER_CAPABILITIES, PROVIDERS, ReputationEngine, ReputationStorage
from .storage import Storage, read_json
from .viewer import ViewerRepository

MAX_SITE_BYTES = 65_536
ALLOWED_TOP_LEVEL = {
    "web",
    "monitoring",
    "security",
    "geoip",
    "linode",
    "notifications",
    "identity",
    "reputation",
    "service_ports",
    "url_checks",
    "peer_aliases",
    "plex_servers",
    "caddy_activity_sources",
    "topology_services",
}
PROHIBITED_KEY_PATTERN = re.compile(r"(?:secret|password|token|private[_-]?key|cookie)", re.I)
ALLOWED_SECRET_NAMES = frozenset(
    {
        "plex_token",
        "ntfy_url",
        "ntfy_token",
        "linode_api_token",
        "abuseipdb_api_key",
        "greynoise_api_key",
        "spamhaus_dqs_key",
        "virustotal_api_key",
    }
)
MAX_TRANSACTION_RECORDS = 100
MAX_BACKUP_FILES = 200
CADDY_LOG_ROOT = Path("/var/log/caddy")
HOSTNAME_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$",
    re.I,
)
CADDY_CONFIG_CANDIDATES = (Path("/etc/caddy/Caddyfile"), Path("/etc/Caddyfile"))
OAUTH_CONFIG_CANDIDATES = (
    Path("/etc/oauth2-proxy/oauth2-proxy.cfg"),
    Path("/etc/oauth2-proxy.cfg"),
    Path("/etc/oauth2-proxy/oauth2-proxy.toml"),
)
CADDY_BINARY_CANDIDATES = (Path("/usr/bin/caddy"), Path("/usr/local/bin/caddy"))
OAUTH_BINARY_CANDIDATES = (Path("/usr/local/bin/oauth2-proxy"), Path("/usr/bin/oauth2-proxy"))
NOTIFICATION_SEVERITIES = frozenset({"low", "medium", "high", "critical"})
SECRET_REVEAL_SECONDS = 30
LOGGER = logging.getLogger("edgewatch.admin")


def _path_is_file(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        # Discovery must tolerate protected parent directories when tests or
        # unprivileged callers cannot stat a host-level configuration path.
        return False


def _first_existing(explicit: Path | None, candidates: tuple[Path, ...]) -> Path | None:
    if explicit is not None:
        return explicit if _path_is_file(explicit) else None
    return next((path for path in candidates if _path_is_file(path)), None)


def _first_executable(explicit: Path | None, candidates: tuple[Path, ...], command: str) -> Path | None:
    if explicit is not None:
        return explicit if _path_is_file(explicit) and os.access(explicit, os.X_OK) else None
    discovered = shutil.which(command)
    if discovered:
        return Path(discovered)
    return next((path for path in candidates if _path_is_file(path) and os.access(path, os.X_OK)), None)


def _validate_hostname(value: str) -> str:
    hostname = str(value or "").strip().lower().rstrip(".")
    if "://" in hostname or "/" in hostname or ":" in hostname:
        raise ValueError("Landing page must be a hostname only, without a scheme, port, or path")
    try:
        hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("Landing page hostname is not valid") from exc
    if not HOSTNAME_PATTERN.fullmatch(hostname):
        raise ValueError("Landing page must be a valid fully qualified domain name")
    if hostname.endswith((".local", ".localhost", ".internal", ".invalid", ".test")):
        raise ValueError("Landing page must be a publicly resolvable hostname")
    return hostname


def _resolve_addresses(hostname: str) -> list[str]:
    if not hostname:
        return []
    try:
        return sorted({str(item[4][0]).split("%", 1)[0] for item in socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)})
    except OSError:
        return []


def _oauth_values(path: Path | None) -> dict[str, Any]:
    if path is None or not path.is_file():
        return {}
    raw = _read_raw(path)
    redirect_url = str(raw.get("redirect_url", "") or "").strip()
    parsed = urlsplit(redirect_url)
    scopes = tuple(item for item in str(raw.get("scope", "") or "").split() if item)
    whitelist = raw.get("whitelist_domains", [])
    if not isinstance(whitelist, list):
        whitelist = []
    refresh = str(raw.get("cookie_refresh", "") or "").strip()
    issuer_url = str(raw.get("oidc_issuer_url", "") or "").strip()
    issuer = urlsplit(issuer_url)
    issuer_parts = [item for item in issuer.path.split("/") if item]
    tenant_id = issuer_parts[0] if issuer.hostname == "login.microsoftonline.com" and issuer_parts else ""
    return {
        "redirect_url": redirect_url,
        "hostname": (parsed.hostname or "").lower(),
        "scope": list(scopes),
        "whitelist_domains": [str(item) for item in whitelist],
        "cookie_refresh": refresh,
        "cookie_expire": str(raw.get("cookie_expire", "") or "").strip(),
        "provider": str(raw.get("provider", "") or "").strip(),
        "provider_display_name": str(raw.get("provider_display_name", "") or "").strip(),
        "issuer_url": issuer_url,
        "tenant_id": tenant_id,
        "client_id": str(raw.get("client_id", "") or "").strip(),
        "client_credential_configured": bool(raw.get("client_secret_file") or raw.get("client_secret")),
        "refresh_ready": "offline_access" in scopes and refresh.lower() not in {"", "0", "0s", "0m", "0h"},
    }


def _candidate_host_from_config(config: Any) -> str:
    for value in getattr(config, "allowed_hosts", ()):
        host = str(value).lower().split(":", 1)[0].rstrip(".")
        if host not in {"", "*", "localhost", "127.0.0.1", "::1"} and not host.startswith("*."):
            return host
    return ""


def _landing_status(config: Any, *, caddy_path: Path | None, oauth_path: Path | None) -> dict[str, Any]:
    oauth = _oauth_values(oauth_path)
    hostname = str(oauth.get("hostname") or _candidate_host_from_config(config))
    addresses = _resolve_addresses(hostname)
    current_url = f"https://{hostname}" if hostname else ""
    return {
        "hostname": hostname,
        "public_url": current_url,
        "callback_url": f"{current_url}/oauth2/callback" if current_url else "",
        "caddy_config_path": str(caddy_path or ""),
        "caddy_configured": bool(caddy_path and caddy_path.is_file()),
        "oauth_config_path": str(oauth_path or ""),
        "oauth_configured": bool(oauth_path and oauth_path.is_file()),
        "dns_addresses": addresses,
        "dns_ready": bool(addresses),
        "oauth_scope": list(oauth.get("scope") or []),
        "oauth_provider": str(oauth.get("provider_display_name") or oauth.get("provider") or ""),
        "oauth_issuer_url": str(oauth.get("issuer_url") or ""),
        "entra_tenant_id": str(oauth.get("tenant_id") or ""),
        "oauth_client_id": str(oauth.get("client_id") or ""),
        "oauth_client_credential_configured": bool(oauth.get("client_credential_configured")),
        "cookie_refresh": str(oauth.get("cookie_refresh") or ""),
        "cookie_expire": str(oauth.get("cookie_expire") or ""),
        "refresh_ready": bool(oauth.get("refresh_ready")),
        "redirect_url": str(oauth.get("redirect_url") or ""),
        "whitelist_domains": list(oauth.get("whitelist_domains") or []),
    }


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    return _toml_string(str(value))


def _toml_assignment_end(
    lines: list[str], start: int, end: int, section: str
) -> int:
    """Return the first line after one complete TOML assignment."""
    snippet: list[str] = []
    for index in range(start, end):
        snippet.append(lines[index])
        try:
            tomllib.loads(f"[{section}]\n" + "\n".join(snippet) + "\n")
        except tomllib.TOMLDecodeError:
            continue
        return index + 1
    return min(start + 1, end)


def _upsert_toml_section_values(text: str, section: str, values: dict[str, Any]) -> str:
    lines = str(text or "").replace("\r\n", "\n").split("\n")
    section_pattern = re.compile(rf"^\s*\[{re.escape(section)}\]\s*(?:#.*)?$")
    any_section_pattern = re.compile(r"^\s*\[\[?[^\]]+\]?\]\s*(?:#.*)?$")
    start = next((index for index, line in enumerate(lines) if section_pattern.match(line)), -1)
    if start < 0:
        while lines and not lines[-1].strip():
            lines.pop()
        if lines:
            lines.append("")
        lines.append(f"[{section}]")
        lines.extend(f"{key} = {_toml_value(value)}" for key, value in values.items())
        lines.append("")
        return "\n".join(lines)

    end = len(lines)
    for index in range(start + 1, len(lines)):
        if any_section_pattern.match(lines[index]):
            end = index
            break

    remaining = dict(values)
    body: list[str] = []
    index = start + 1
    while index < end:
        matched_key = next(
            (
                key
                for key in remaining
                if re.match(rf"^\s*{re.escape(key)}\s*=", lines[index])
            ),
            None,
        )
        if matched_key is None:
            body.append(lines[index])
            index += 1
            continue

        comment = ""
        if "#" in lines[index]:
            comment = " " + lines[index][lines[index].index("#") :].strip()
        body.append(f"{matched_key} = {_toml_value(remaining.pop(matched_key))}{comment}")
        index = _toml_assignment_end(lines, index, end, section)

    if remaining:
        body.extend(f"{key} = {_toml_value(value)}" for key, value in remaining.items())

    return "\n".join(lines[: start + 1] + body + lines[end:])


def _normalize_url_checks_for_landing(
    text: str, old_hostname: str, new_hostname: str
) -> str:
    lines = str(text or "").replace("\r\n", "\n").split("\n")
    header_pattern = re.compile(r"^\s*\[\[url_checks\]\]\s*(?:#.*)?$")
    any_section_pattern = re.compile(r"^\s*\[\[?[^\]]+\]?\]\s*(?:#.*)?$")
    index = 0

    while index < len(lines):
        if not header_pattern.match(lines[index]):
            index += 1
            continue

        end = len(lines)
        for candidate in range(index + 1, len(lines)):
            if any_section_pattern.match(lines[candidate]):
                end = candidate
                break

        block = "\n".join(lines[index:end]) + "\n"
        try:
            parsed = tomllib.loads(block)
            url = str(parsed["url_checks"][0].get("url") or "")
        except (KeyError, IndexError, TypeError, tomllib.TOMLDecodeError):
            index = end
            continue

        parts = urlsplit(url)
        if (parts.hostname or "").lower() != old_hostname.lower():
            index = end
            continue

        port = f":{parts.port}" if parts.port is not None else ""
        updated_url = parts._replace(netloc=f"{new_hostname}{port}").geturl()
        for line_index in range(index + 1, end):
            match = re.match(r"^(\s*)url\s*=", lines[line_index])
            if match:
                lines[line_index] = f"{match.group(1)}url = {_toml_string(updated_url)}"
                break
        index = end

    return "\n".join(lines)


def _normalize_site_for_landing(config: Any, site_text: str, old_hostname: str, new_hostname: str) -> str:
    allowed_hosts: list[str] = []
    for item in config.allowed_hosts:
        candidate = str(item)
        if candidate not in allowed_hosts:
            allowed_hosts.append(candidate)
    if new_hostname not in allowed_hosts:
        allowed_hosts.append(new_hostname)
    normalized = _upsert_toml_section_values(site_text, "web", {"allowed_hosts": allowed_hosts})
    expected: list[str] = [new_hostname]
    for item in config.expected_public_hostnames:
        candidate = str(item)
        if candidate not in expected:
            expected.append(candidate)
    normalized = _upsert_toml_section_values(normalized, "monitoring", {"expected_public_hostnames": expected})
    current_dashboard = str(config.notifications.dashboard_url or "").strip()
    current_dashboard_host = (urlsplit(current_dashboard).hostname or "").lower()
    if not current_dashboard or current_dashboard_host == old_hostname:
        normalized = _upsert_toml_section_values(normalized, "notifications", {"dashboard_url": f"https://{new_hostname}"})
    return _normalize_url_checks_for_landing(normalized, old_hostname, new_hostname)


def _set_toml_key(text: str, key: str, value: Any) -> str:
    rendered = _toml_value(value)
    pattern = re.compile(rf"(?m)^\s*{re.escape(key)}\s*=.*$")
    line = f"{key} = {rendered}"
    if pattern.search(text):
        return pattern.sub(line, text, count=1)
    return text + ("" if text.endswith("\n") else "\n") + line + "\n"


def _oauth_candidate(text: str, new_hostname: str) -> str:
    raw = tomllib.loads(text)
    scopes = [item for item in str(raw.get("scope", "") or "").split() if item]
    if "offline_access" not in scopes:
        scopes.append("offline_access")
    whitelist = raw.get("whitelist_domains", [])
    domains = [str(item).strip() for item in whitelist] if isinstance(whitelist, list) else []
    old_host = (urlsplit(str(raw.get("redirect_url", "") or "")).hostname or "").lower()
    if old_host and old_host not in domains:
        domains.insert(0, old_host)
    if new_hostname not in domains:
        domains.insert(0, new_hostname)
    updated = _set_toml_key(text, "redirect_url", f"https://{new_hostname}/oauth2/callback")
    updated = _set_toml_key(updated, "whitelist_domains", domains)
    updated = _set_toml_key(updated, "scope", " ".join(scopes))
    updated = _set_toml_key(updated, "cookie_refresh", "45m")
    tomllib.loads(updated)
    return updated


def _caddy_add_hostname_alias(text: str, old_hostname: str, new_hostname: str) -> tuple[str, int]:
    if not old_hostname or old_hostname == new_hostname:
        return text, 0
    lines = text.splitlines(keepends=True)
    for index, line in enumerate(lines):
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#") or "{" not in line:
            continue
        brace = line.index("{")
        address_text = line[:brace].strip()
        if not address_text:
            continue
        tokens = [item for item in re.split(r"[\s,]+", address_text) if item]
        parsed: list[tuple[str, str, str]] = []
        for token in tokens:
            match = re.fullmatch(r"(?P<scheme>https?://)?(?P<host>[A-Za-z0-9.-]+)(?P<port>:\d+)?", token)
            if match is None:
                parsed = []
                break
            parsed.append((match.group("scheme") or "", match.group("host").lower().rstrip("."), match.group("port") or ""))
        if not parsed:
            continue
        old_index = next((position for position, item in enumerate(parsed) if item[1] == old_hostname), None)
        if old_index is None:
            continue
        if any(item[1] == new_hostname for item in parsed):
            return text, 0
        scheme, _host, port = parsed[old_index]
        new_address = f"{scheme}{new_hostname}{port}"
        indentation = line[: len(line) - len(line.lstrip())]
        suffix = line[brace:]
        lines[index] = f"{indentation}{address_text}, {new_address} {suffix}"
        return "".join(lines), 1
    raise ValueError(f"The current hostname {old_hostname} was not found in a supported Caddy site-address line")


def _validate_external_candidate(
    binary: Path,
    arguments: list[str],
    label: str,
    *,
    working_directory: Path | None = None,
) -> None:
    result = subprocess.run(
        [str(binary), *arguments],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
        cwd=str(working_directory) if working_directory else None,
    )  # nosec B603
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or f"{label} validation failed").strip()
        raise ValueError(f"{label} validation failed: {detail[:600]}")


def _temporary_candidate(path: Path, text: str, suffix: str) -> Path:
    candidate = path.with_name(f".{path.name}.edgewatch-{suffix}-{uuid.uuid4().hex}.tmp")
    candidate.write_text(text, encoding="utf-8")
    os.chmod(candidate, stat.S_IMODE(path.stat().st_mode))
    return candidate


def _prepare_landing_change(request: dict[str, Any], *, config: Any, site_text: str, caddy_path: Path | None, oauth_path: Path | None, caddy_binary: Path | None, oauth_binary: Path | None) -> dict[str, Any]:
    landing = request.get("landing_page")
    if not isinstance(landing, dict):
        return {"changed": False, "site_text": site_text, "public_url": "", "hostname": "", "caddy_text": None, "oauth_text": None, "preflight": {}}
    current = _landing_status(config, caddy_path=caddy_path, oauth_path=oauth_path)
    old_hostname = str(current.get("hostname") or "")
    new_hostname = _validate_hostname(str(landing.get("hostname") or old_hostname))
    changed = bool(old_hostname and new_hostname != old_hostname)
    if not old_hostname:
        raise ValueError("The current EdgeWatch public hostname could not be discovered")
    if changed and not bool(landing.get("entra_redirect_confirmed")):
        raise ValueError(f"Add https://{new_hostname}/oauth2/callback to the Microsoft Entra app registration and confirm it before applying")
    normalized_site = _normalize_site_for_landing(config, site_text, old_hostname, new_hostname)
    current_addresses = _resolve_addresses(old_hostname)
    new_addresses = _resolve_addresses(new_hostname)
    dns_matches = bool(new_addresses and set(new_addresses).intersection(current_addresses))
    preflight = {
        "current_hostname": old_hostname,
        "hostname": new_hostname,
        "public_url": f"https://{new_hostname}",
        "callback_url": f"https://{new_hostname}/oauth2/callback",
        "current_dns_addresses": current_addresses,
        "dns_addresses": new_addresses,
        "dns_matches_current_vps": dns_matches,
        "caddy_configured": bool(caddy_path),
        "oauth_configured": bool(oauth_path),
        "entra_redirect_confirmed": bool(landing.get("entra_redirect_confirmed")),
        "transition_alias_retained": bool(changed),
    }
    if not changed:
        return {"changed": False, "site_text": normalized_site, "public_url": f"https://{new_hostname}", "hostname": new_hostname, "caddy_text": None, "oauth_text": None, "preflight": preflight}
    if not current_addresses:
        raise ValueError(f"DNS for the current EdgeWatch hostname {old_hostname} could not be verified")
    if not new_addresses:
        raise ValueError(f"DNS for {new_hostname} does not resolve yet")
    if not dns_matches:
        raise ValueError(f"DNS for {new_hostname} does not resolve to the current EdgeWatch VPS")
    if caddy_path is None or oauth_path is None:
        raise ValueError("Caddy and oauth2-proxy configuration files must be discoverable before changing the landing page")
    if caddy_binary is None or oauth_binary is None:
        raise ValueError("Caddy and oauth2-proxy binaries must be available for validation")
    caddy_text, replacements = _caddy_add_hostname_alias(caddy_path.read_text(encoding="utf-8"), old_hostname, new_hostname)
    oauth_text = _oauth_candidate(oauth_path.read_text(encoding="utf-8"), new_hostname)
    caddy_candidate = _temporary_candidate(caddy_path, caddy_text, "caddy-validate")
    oauth_candidate = _temporary_candidate(oauth_path, oauth_text, "oauth-validate")
    try:
        _validate_external_candidate(
            caddy_binary,
            ["validate", "--config", str(caddy_candidate), "--adapter", "caddyfile"],
            "Caddy",
            working_directory=caddy_path.parent,
        )
        _validate_external_candidate(
            oauth_binary,
            [f"--config={oauth_candidate}", "--config-test"],
            "oauth2-proxy",
            working_directory=oauth_path.parent,
        )
    finally:
        caddy_candidate.unlink(missing_ok=True)
        oauth_candidate.unlink(missing_ok=True)
    preflight.update({
        "caddy_valid": True,
        "oauth_valid": True,
        "caddy_alias_added": bool(replacements),
        "caddy_alias_present": True,
    })
    return {"changed": True, "site_text": normalized_site, "public_url": f"https://{new_hostname}", "hostname": new_hostname, "caddy_text": caddy_text, "oauth_text": oauth_text, "preflight": preflight}


def _toml_string(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"'


def _read_raw(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    with path.open("rb") as handle:
        return tomllib.load(handle)


def _validate_overlay_keys(value: Any, path: tuple[str, ...] = ()) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            key_text = str(key)
            if (*path, key_text) == ("security", "ssh_password_auth_score"):
                if type(child) is not int or not 0 <= child <= 100:
                    raise ValueError("SSH password risk score must be an integer from 0 to 100")
                continue
            if PROHIBITED_KEY_PATTERN.search(key_text):
                raise ValueError(
                    f"Secrets are not permitted in site configuration: {'.'.join((*path, key_text))}"
                )
            _validate_overlay_keys(child, (*path, key_text))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _validate_overlay_keys(child, (*path, str(index)))


def validate_site_toml(config_path: Path, site_text: str) -> dict[str, Any]:
    encoded = site_text.encode("utf-8")
    if len(encoded) > MAX_SITE_BYTES:
        raise ValueError("Site configuration is too large")
    try:
        overlay = tomllib.loads(site_text or "")
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"Site configuration is not valid TOML: {exc}") from exc
    unknown = sorted(set(overlay) - ALLOWED_TOP_LEVEL)
    if unknown:
        raise ValueError(f"Unsupported top-level section(s): {', '.join(unknown)}")
    _validate_overlay_keys(overlay)

    base_text = config_path.read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory(prefix="edgewatch-admin-validate-") as folder:
        directory = Path(folder)
        temporary_site = directory / "site.toml"
        temporary_config = directory / "config.toml"
        temporary_site.write_text(site_text, encoding="utf-8")
        replacement = f"site_config_path = {_toml_string(str(temporary_site))}"
        if re.search(r"^site_config_path\s*=.*$", base_text, flags=re.MULTILINE):
            candidate_base = re.sub(
                r"^site_config_path\s*=.*$",
                replacement,
                base_text,
                count=1,
                flags=re.MULTILINE,
            )
        else:
            candidate_base = re.sub(
                r"^\[app\]\s*$",
                "[app]\n" + replacement,
                base_text,
                count=1,
                flags=re.MULTILINE,
            )
        temporary_config.write_text(candidate_base, encoding="utf-8")
        parsed = load_config(temporary_config)
    allowed_log_root = CADDY_LOG_ROOT.resolve(strict=False)
    for source in parsed.caddy_activity_sources:
        resolved = source.log_path.resolve(strict=False)
        if not source.log_path.is_absolute() or not resolved.is_relative_to(allowed_log_root):
            raise ValueError("caddy_activity_sources.log_path must remain under /var/log/caddy")
    return {
        "sections": sorted(overlay),
        "allowed_hosts": list(parsed.allowed_hosts),
        "plex_servers": len(parsed.plex_servers),
        "url_checks": len(parsed.url_checks),
        "topology_services": len(parsed.topology_services),
        "reputation_enabled": bool(parsed.reputation.enabled),
    }


def _load_candidate_configuration(config_path: Path, site_text: str, secret_text: str) -> tuple[Any, Any]:
    base_text = config_path.read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory(prefix="edgewatch-admin-candidate-") as folder:
        directory = Path(folder)
        site_path = directory / "site.toml"
        secrets_path = directory / "secrets.toml"
        candidate_config = directory / "config.toml"
        site_path.write_text(site_text, encoding="utf-8")
        secrets_path.write_text(secret_text, encoding="utf-8")
        replacements = {"site_config_path": str(site_path), "secrets_path": str(secrets_path)}
        candidate = base_text
        for key, value in replacements.items():
            rendered = f"{key} = {_toml_string(value)}"
            pattern = rf"(?m)^\s*{re.escape(key)}\s*=.*$"
            if re.search(pattern, candidate):
                candidate = re.sub(pattern, rendered, candidate, count=1)
            else:
                candidate = re.sub(r"(?m)^\s*\[app\]\s*$", f"[app]\n{rendered}", candidate, count=1)
        candidate_config.write_text(candidate, encoding="utf-8")
        return load_config(candidate_config), load_secrets(secrets_path)


def _validate_notification_candidate(config: Any, secrets: Any, *, strict: bool = True) -> dict[str, Any]:
    provider = str(config.notifications.provider or "").lower()
    severity = str(config.notifications.minimum_severity or "").lower()
    if provider != "ntfy":
        raise ValueError("Only the ntfy notification provider is supported in this release")
    if severity not in NOTIFICATION_SEVERITIES:
        raise ValueError("Notification minimum severity must be low, medium, high, or critical")
    missing_destination = bool(config.notifications.enabled and not secrets.ntfy.url)
    if strict and missing_destination:
        raise ValueError("ntfy destination is required when notifications are enabled")
    return {
        "enabled": bool(config.notifications.enabled),
        "provider": provider,
        "minimum_severity": severity,
        "cooldown_seconds": int(config.notifications.cooldown_seconds),
        "recovery_notifications": bool(config.notifications.recovery_notifications),
        "dashboard_url": str(config.notifications.dashboard_url or ""),
        "configured": bool(secrets.ntfy.url),
        "token_configured": bool(secrets.ntfy.token),
        "ready": bool(not config.notifications.enabled or secrets.ntfy.url),
        "configuration_error": "ntfy destination is required" if missing_destination else "",
    }



def _validate_reputation_candidate(
    config: Any,
    secrets: Any,
    *,
    strict: bool = True,
) -> dict[str, Any]:
    provider_configs = {
        "abuseipdb": config.reputation.abuseipdb,
        "greynoise": config.reputation.greynoise,
        "spamhaus": config.reputation.spamhaus,
        "virustotal": config.reputation.virustotal,
    }
    provider_keys = {
        "abuseipdb": secrets.reputation.abuseipdb_api_key,
        "greynoise": secrets.reputation.greynoise_api_key,
        "spamhaus": secrets.reputation.spamhaus_dqs_key,
        "virustotal": secrets.reputation.virustotal_api_key,
    }
    providers: dict[str, dict[str, Any]] = {}
    missing_credentials: list[str] = []
    enabled_names: list[str] = []
    for name, provider in provider_configs.items():
        enabled = bool(provider.enabled)
        credential_configured = bool(provider_keys[name])
        capability = PROVIDER_CAPABILITIES[name]
        credential_required = capability.requires_api_key
        configured = credential_configured or not credential_required
        if enabled:
            enabled_names.append(name)
            if not configured:
                missing_credentials.append(name)
        providers[name] = {
            "enabled": enabled,
            "configured": configured,
            "credential_required": credential_required,
            "credential_configured": credential_configured,
            "daily_query_limit": int(provider.daily_query_limit),
            "max_age_days": int(provider.max_age_days),
            "dataset": str(provider.dataset),
            "capabilities": capability.to_dict(),
        }

    configuration_error = ""
    if config.reputation.enabled and not enabled_names:
        configuration_error = "At least one reputation provider must be enabled"
    elif missing_credentials:
        configuration_error = (
            "Required reputation credential missing for: "
            + ", ".join(missing_credentials)
        )
    if strict and configuration_error:
        raise ValueError(configuration_error)

    ready_providers = [
        name
        for name, value in providers.items()
        if value["enabled"] and value["configured"]
    ]
    return {
        "enabled": bool(config.reputation.enabled),
        "mode": "observe_only",
        "enforcement_enabled": False,
        "main_dashboard_enabled": False,
        "cache_seconds": int(config.reputation.cache_seconds),
        "error_cache_seconds": int(config.reputation.error_cache_seconds),
        "lookup_timeout_seconds": float(config.reputation.lookup_timeout_seconds),
        "worker_interval_seconds": float(config.reputation.worker_interval_seconds),
        "queue_limit": int(config.reputation.queue_limit),
        "observation_retention_days": int(config.reputation.observation_retention_days),
        "provider_query_retention_days": int(config.reputation.provider_query_retention_days),
        "cleanup_interval_seconds": int(config.reputation.cleanup_interval_seconds),
        "cleanup_batch_size": int(config.reputation.cleanup_batch_size),
        "providers": providers,
        "enabled_providers": enabled_names,
        "ready_providers": ready_providers,
        "ready": bool(ready_providers) and not configuration_error,
        "configuration_error": configuration_error,
    }


def _reputation_runtime_status(config: Any, secrets: Any, *, include_history: bool = True) -> dict[str, Any]:
    configuration = _validate_reputation_candidate(config, secrets, strict=False)
    try:
        engine = ReputationEngine(
            config.reputation,
            secrets.reputation,
            ReputationStorage(config.data_dir / "control" / "reputation.db"),
            initialize_storage=False,
        )
        runtime = engine.status(include_history=include_history)
    except (OSError, sqlite3.Error, ValueError) as exc:
        runtime = {
            "enabled": bool(config.reputation.enabled),
            "mode": "observe_only",
            "enforcement_enabled": False,
            "storage_error": str(exc)[:240],
            "recent": [],
        }
    return {"configuration": configuration, "runtime": runtime}


def _secret_value(path: Path, name: str) -> str:
    secrets = load_secrets(path)
    values = {
        "plex_token": secrets.default_plex_token,
        "ntfy_url": secrets.ntfy.url,
        "ntfy_token": secrets.ntfy.token,
        "linode_api_token": secrets.linode_api_token,
        "abuseipdb_api_key": secrets.reputation.abuseipdb_api_key,
        "greynoise_api_key": secrets.reputation.greynoise_api_key,
        "spamhaus_dqs_key": secrets.reputation.spamhaus_dqs_key,
        "virustotal_api_key": secrets.reputation.virustotal_api_key,
    }
    if name not in values:
        raise ValueError("Unsupported secret field")
    return str(values[name] or "")


def _render_secrets(raw: dict[str, Any]) -> str:
    plex = raw.get("plex") if isinstance(raw.get("plex"), dict) else {}
    ntfy = raw.get("ntfy") if isinstance(raw.get("ntfy"), dict) else {}
    linode = raw.get("linode") if isinstance(raw.get("linode"), dict) else {}
    reputation = raw.get("reputation") if isinstance(raw.get("reputation"), dict) else {}
    lines = [
        "# Managed by EdgeWatch Admin Console. Stored values are returned only by an explicit administrator reveal action.",
        "",
        "[plex]",
        f"token = {_toml_string(str(plex.get('token', '') or ''))}",
    ]
    for item in raw.get("plex_tokens", []):
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", "") or "").strip()
        token = str(item.get("token", "") or "").strip()
        if not name or not token:
            continue
        lines.extend(
            ["", "[[plex_tokens]]", f"name = {_toml_string(name)}", f"token = {_toml_string(token)}"]
        )
    lines.extend(
        [
            "",
            "[ntfy]",
            f"url = {_toml_string(str(ntfy.get('url', '') or ''))}",
            f"token = {_toml_string(str(ntfy.get('token', '') or ''))}",
            "",
            "[linode]",
            f"api_token = {_toml_string(str(linode.get('api_token', '') or ''))}",
            "",
            "[reputation]",
            f"abuseipdb_api_key = {_toml_string(str(reputation.get('abuseipdb_api_key', '') or ''))}",
            f"greynoise_api_key = {_toml_string(str(reputation.get('greynoise_api_key', '') or ''))}",
            f"spamhaus_dqs_key = {_toml_string(str(reputation.get('spamhaus_dqs_key', '') or ''))}",
            f"virustotal_api_key = {_toml_string(str(reputation.get('virustotal_api_key', '') or ''))}",
            "",
        ]
    )
    return "\n".join(lines)


def _apply_secret_updates(raw: dict[str, Any], updates: dict[str, Any], clear: list[str]) -> dict[str, Any]:
    unknown_updates = sorted(set(updates) - ALLOWED_SECRET_NAMES)
    unknown_clear = sorted(set(clear) - ALLOWED_SECRET_NAMES)
    if unknown_updates or unknown_clear:
        unknown = sorted(set((*unknown_updates, *unknown_clear)))
        raise ValueError(f"Unsupported secret field(s): {', '.join(unknown)}")
    if len(clear) != len(set(clear)):
        raise ValueError("Duplicate clear_secrets entries are not permitted")
    result = json.loads(json.dumps(raw)) if raw else {}
    result.setdefault("plex", {})
    result.setdefault("ntfy", {})
    result.setdefault("linode", {})
    result.setdefault("reputation", {})
    mappings = {
        "plex_token": ("plex", "token", 4096),
        "ntfy_url": ("ntfy", "url", 2048),
        "ntfy_token": ("ntfy", "token", 4096),
        "linode_api_token": ("linode", "api_token", 4096),
        "abuseipdb_api_key": ("reputation", "abuseipdb_api_key", 4096),
        "greynoise_api_key": ("reputation", "greynoise_api_key", 4096),
        "spamhaus_dqs_key": ("reputation", "spamhaus_dqs_key", 4096),
        "virustotal_api_key": ("reputation", "virustotal_api_key", 4096),
    }
    for name, (section, key, limit) in mappings.items():
        if name in clear:
            result[section][key] = ""
            continue
        value = updates.get(name)
        if value is None or str(value) == "":
            continue
        text = str(value).strip()
        if len(text) > limit or any(ord(character) < 32 for character in text):
            raise ValueError(f"Invalid {name}")
        if name == "ntfy_url" and text and not text.lower().startswith(("http://", "https://")):
            raise ValueError("ntfy_url must begin with http:// or https://")
        result[section][key] = text
    return result


def _secret_descriptor(value: str) -> dict[str, Any]:
    text = str(value or "")
    configured = bool(text)
    return {
        "configured": configured,
        "length": len(text) if configured else 0,
        "suffix": text[-4:] if configured else "",
    }


def _secret_status(path: Path) -> dict[str, Any]:
    secrets = load_secrets(path)
    status = {
        "plex_token": bool(secrets.default_plex_token),
        "plex_token_overrides": len(secrets.plex_tokens),
        "ntfy_url": bool(secrets.ntfy.url),
        "ntfy_token": bool(secrets.ntfy.token),
        "linode_api_token": bool(secrets.linode_api_token),
        "abuseipdb_api_key": bool(secrets.reputation.abuseipdb_api_key),
        "greynoise_api_key": bool(secrets.reputation.greynoise_api_key),
        "spamhaus_dqs_key": bool(secrets.reputation.spamhaus_dqs_key),
        "virustotal_api_key": bool(secrets.reputation.virustotal_api_key),
    }
    status["details"] = {
        "plex_token": _secret_descriptor(secrets.default_plex_token),
        "ntfy_url": _secret_descriptor(secrets.ntfy.url),
        "ntfy_token": _secret_descriptor(secrets.ntfy.token),
        "linode_api_token": _secret_descriptor(secrets.linode_api_token),
        "abuseipdb_api_key": _secret_descriptor(
            secrets.reputation.abuseipdb_api_key
        ),
        "greynoise_api_key": _secret_descriptor(
            secrets.reputation.greynoise_api_key
        ),
        "spamhaus_dqs_key": _secret_descriptor(
            secrets.reputation.spamhaus_dqs_key
        ),
        "virustotal_api_key": _secret_descriptor(
            secrets.reputation.virustotal_api_key
        ),
    }
    return status


def _atomic_write(path: Path, text: str, mode: int, uid: int, gid: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.edgewatch-admin-{uuid.uuid4().hex}.tmp")
    try:
        temporary.write_text(text, encoding="utf-8")
        os.chmod(temporary, mode)
        os.chown(temporary, uid, gid)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def _file_snapshot(path: Path, backup_dir: Path, transaction_id: str) -> dict[str, Any]:
    backup_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(backup_dir, 0o700)
    record: dict[str, Any] = {"path": str(path), "existed": path.exists()}
    if path.exists():
        st = path.stat()
        backup = backup_dir / f"{path.name}.{transaction_id}.bak"
        shutil.copy2(path, backup)
        record.update(
            {"backup": str(backup), "mode": stat.S_IMODE(st.st_mode), "uid": st.st_uid, "gid": st.st_gid}
        )
    return record


def _restore(record: dict[str, Any]) -> None:
    path = Path(str(record["path"]))
    if record.get("existed"):
        backup = Path(str(record["backup"]))
        shutil.copy2(backup, path)
        os.chmod(path, int(record["mode"]))
        os.chown(path, int(record["uid"]), int(record["gid"]))
    else:
        path.unlink(missing_ok=True)


def _prune_old_files(
    directory: Path,
    pattern: str,
    keep: int,
    *,
    protected: tuple[Path, ...] = (),
) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    protected_paths = {path.resolve(strict=False) for path in protected if path.exists()}
    candidates = [
        path
        for path in directory.glob(pattern)
        if path.is_file() and path.resolve(strict=False) not in protected_paths
    ]
    candidates.sort(key=lambda path: (path.stat().st_mtime_ns, path.name), reverse=True)
    available = max(0, keep - len(protected_paths))
    for stale in candidates[available:]:
        stale.unlink(missing_ok=True)


def _write_transaction(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
    os.chmod(temporary, 0o640)
    try:
        import grp

        os.chown(temporary, 0, grp.getgrnam("edgewatch").gr_gid)
    except (KeyError, PermissionError):
        pass
    temporary.replace(path)
    _prune_old_files(
        path.parent,
        "*.json",
        MAX_TRANSACTION_RECORDS,
        protected=(path,),
    )


def _systemctl_action(arguments: list[str], label: str, timeout: int = 45) -> None:
    result = subprocess.run(["/usr/bin/systemctl", *arguments], capture_output=True, text=True, timeout=timeout, check=False)  # nosec B603
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or f"{label} failed").strip()
        raise RuntimeError(detail[:600])


def _apply_service_plan(plan: dict[str, Any]) -> None:
    if plan.get("caddy_changed"):
        _systemctl_action(["reload", "caddy.service"], "Caddy reload")
    if plan.get("oauth_changed"):
        _systemctl_action(["restart", "oauth2-proxy.service"], "oauth2-proxy restart")
    _systemctl_action(["restart", "edgewatch-agent.service", "edgewatch-web.service"], "EdgeWatch service restart")
    for service in ("edgewatch-agent.service", "edgewatch-web.service"):
        _systemctl_action(["is-active", "--quiet", service], f"{service} readiness", timeout=10)
    if plan.get("oauth_changed"):
        _systemctl_action(["is-active", "--quiet", "oauth2-proxy.service"], "oauth2-proxy readiness", timeout=10)
    if plan.get("caddy_changed"):
        _systemctl_action(["is-active", "--quiet", "caddy.service"], "Caddy readiness", timeout=10)


def _restart_and_validate(transaction_path: Path, records: list[dict[str, Any]], service_plan: dict[str, Any] | None = None) -> None:
    payload = json.loads(transaction_path.read_text(encoding="utf-8"))
    plan = dict(service_plan or {})
    try:
        time.sleep(1.0)
        _apply_service_plan(plan)
        deadline = time.monotonic() + 60
        last_error = "health endpoint did not become ready"
        while time.monotonic() < deadline:
            try:
                with urlopen("http://127.0.0.1:8765/healthz", timeout=2) as response:  # nosec B310
                    health = json.loads(response.read())
                if health.get("status") == "ok" and health.get("version") == __version__:
                    message = "Configuration applied and runtime validation passed."
                    if plan.get("public_url"):
                        message = f"Configuration applied. Continue at {plan['public_url']} and sign in again with the updated Microsoft Entra redirect."
                    payload.update({
                        "state": "applied",
                        "completed_at": int(time.time()),
                        "message": message,
                        "public_url": str(plan.get("public_url") or ""),
                        "reauthentication_required": bool(plan.get("public_url")),
                    })
                    _write_transaction(transaction_path, payload)
                    return
                last_error = f"unexpected health response: {health}"
            except (OSError, ValueError, URLError) as exc:
                last_error = str(exc)
            time.sleep(1)
        raise RuntimeError(last_error)
    except Exception as exc:
        for record in reversed(records):
            _restore(record)
        try:
            _apply_service_plan(plan)
        except Exception as restore_exc:
            LOGGER.error("Rollback service recovery failed: %s", restore_exc)
        payload.update({"state": "rolled_back", "completed_at": int(time.time()), "message": f"Configuration failed runtime validation and was restored: {exc}"})
        _write_transaction(transaction_path, payload)


def _host_allowed(host: str, allowed_hosts: list[str]) -> bool:
    normalized = host.lower().rstrip(".")
    for candidate in allowed_hosts:
        allowed = candidate.lower().split(":", 1)[0].rstrip(".")
        if allowed == "*" or normalized == allowed:
            return True
        if allowed.startswith("*.") and normalized.endswith(allowed[1:]):
            return True
    return False


def handle_request(
    request: dict[str, Any],
    *,
    config_path: Path,
    backup_dir: Path,
    transaction_dir: Path,
    caddy_config_path: Path | None = None,
    oauth_config_path: Path | None = None,
    caddy_binary: Path | None = None,
    oauth_binary: Path | None = None,
) -> tuple[dict[str, Any], Callable[[], None] | None]:
    config = load_config(config_path)
    site_path = config.site_config_path
    secrets_path = config.secrets_path
    action = str(request.get("action") or "").strip().lower()
    caddy_path = _first_existing(caddy_config_path, CADDY_CONFIG_CANDIDATES)
    oauth_path = _first_existing(oauth_config_path, OAUTH_CONFIG_CANDIDATES)
    caddy_exec = _first_executable(caddy_binary, CADDY_BINARY_CANDIDATES, "caddy")
    oauth_exec = _first_executable(oauth_binary, OAUTH_BINARY_CANDIDATES, "oauth2-proxy")

    viewer_actions = {
        "viewer-summary",
        "viewer-connection-detail",
        "viewer-protection-activity",
        "viewer-protection-records",
    }
    if action in viewer_actions:
        effective_config = load_config(config_path)
        effective_secrets = load_secrets(secrets_path)
        try:
            snapshot = read_json(effective_config.snapshot_path)
        except (FileNotFoundError, OSError, ValueError) as exc:
            raise ValueError("Collector snapshot is unavailable") from exc
        repository = ViewerRepository(
            effective_config.data_dir / "control" / "protection.db",
            effective_config.data_dir / "control" / "reputation.db",
            effective_config.data_dir / "control" / "connections.db",
        )
        if action == "viewer-protection-records":
            return ({"ok": True, **repository.protection_records(request["kind"], int(request.get("before", 0)))}, None)
        if action == "viewer-summary":
            scope = str(request.get("scope") or "active").lower()
            if scope not in {"active", "recent"}:
                raise ValueError("Unsupported connection scope")
            payload = repository.viewer_summary(
                snapshot,
                effective_config.reputation,
                effective_secrets.reputation,
                scope=scope,
                connection_limit=max(1, min(75, int(request.get("connection_limit") or 75))),
                activity_limit=max(1, min(25, int(request.get("activity_limit") or 12))),
            )
            return ({"ok": True, **payload}, None)
        if action == "viewer-connection-detail":
            key = str(request.get("connection_id") or "")
            if not re.fullmatch(r"conn_[0-9a-f]{20}", key):
                raise ValueError("Invalid connection identifier")
            detail = repository.connection_detail(snapshot, key)
            if detail is None:
                raise ValueError("Connection not found")
            return ({"ok": True, "connection": detail}, None)
        return ({
            "ok": True,
            **repository.recent_activity(
                limit=max(1, min(50, int(request.get("limit") or 12))),
                cursor=str(request.get("cursor") or "") or None,
            ),
        }, None)

    if action.startswith("connection-") or action.startswith("device-alias-"):
        flow_storage = FlowStorage(config.data_dir / "control" / "connections.db")
        flow_storage.initialize()
        actor = str(request.get("actor") or "unknown")[:254]
        if action == "connection-diagnostics":
            return ({"ok": True, **flow_storage.diagnostics()}, None)
        if action == "connection-query":
            filters = request.get("filters") if isinstance(request.get("filters"), dict) else {}
            allowed_filters = {
                str(key): str(value)[:240]
                for key, value in filters.items()
                if str(key) in {"remote_ip", "local_ip", "flow_id", "device", "process", "systemd_unit", "container", "vpn_peer", "provider", "service_family", "interface", "origin_type"}
                and str(value).strip()
            }
            page = flow_storage.query_page(
                allowed_filters,
                active_only=bool(request.get("active_only")),
                limit=max(1, min(50, int(request.get("limit") or 25))),
                cursor=str(request.get("cursor") or "") or None,
            )
            return ({"ok": True, **page, "diagnostics": flow_storage.diagnostics()}, None)
        if action == "device-alias-set":
            alias = flow_storage.set_device_alias(
                address=str(request.get("address") or ""),
                canonical_name=str(request.get("canonical_name") or ""),
                actor=actor,
            )
            return ({"ok": True, "device_alias": alias}, None)
        if action == "device-alias-remove":
            removed = flow_storage.remove_device_alias(
                address=str(request.get("address") or ""), actor=actor
            )
            return ({"ok": True, "removed": removed}, None)
        raise ValueError("Unsupported connection intelligence action")

    if action.startswith("protection-"):
        protection = ProtectionStorage(config.data_dir / "control" / "protection.db")
        protection.initialize()
        actor = str(request.get("actor") or "unknown")[:254]
        if action == "protection-status":
            return ({"ok": True, **protection.status()}, None)
        if action == "protection-preflight":
            return ({"ok": True, **protection.firewall_preflight()}, None)
        if action == "protection-policy":
            row = protection.update_policy(rule_id=str(request.get("rule_id") or ""), enabled=bool(request.get("enabled")), threshold=int(request.get("threshold") or 1), window_seconds=int(request.get("window_seconds") or 300), block_seconds=int(request.get("block_seconds") or 86400), actor=actor)
            return ({"ok": True, "policy": row}, None)
        if action == "protection-policy-block":
            if actor != "EdgeWatch policy engine":
                raise ValueError("Invalid policy engine actor")
            if str(request.get("source") or "") != "automatic":
                raise ValueError("Invalid automatic block source")
            row = protection.block(ip=str(request.get("ip") or ""), rule_id=str(request.get("rule_id") or "")[:120], category=str(request.get("category") or "")[:160], reason=str(request.get("reason") or "Policy match")[:500], seconds=int(request.get("block_seconds") or 86400), source="automatic", actor=actor, now=int(request.get("now") or time.time()))
            return ({"ok": True, "block": row}, None)
        if action == "protection-block":
            row = protection.block(ip=str(request.get("ip") or ""), rule_id="manual", category="Manual block", reason=str(request.get("reason") or "Administrator manual block")[:500], seconds=None if request.get("block_seconds") is None else int(request["block_seconds"]), source="manual", actor=actor)
            return ({"ok": True, "block": row}, None)
        if action == "protection-allow":
            row = protection.allow(ip=str(request.get("ip") or ""), actor=actor, allow_seconds=None if request.get("allow_seconds") is None else int(request["allow_seconds"]), reason=str(request.get("reason") or "Administrator override")[:500])
            return ({"ok": True, "exception": row}, None)
        if action == "protection-unblock":
            row = protection.unblock(ip=str(request.get("ip") or ""), actor=actor, reason=str(request.get("reason") or "Administrator unblock")[:500])
            return ({"ok": True, "block": row}, None)
        if action == "protection-exception-remove":
            row = protection.remove_exception(ip=str(request.get("ip") or ""), actor=actor, reason=str(request.get("reason") or "Administrator removed allow exception")[:500])
            return ({"ok": True, "exception": row}, None)
        if action == "protection-intelligent-config":
            return ({"ok": True, "configuration": protection.intelligent_config()}, None)
        if action == "protection-intelligent-config-update":
            return ({"ok": True, "configuration": protection.update_intelligent_config(request, actor=actor)}, None)
        if action == "protection-intelligent-decisions":
            filters = request.get("filters") if isinstance(request.get("filters"), dict) else {}
            return ({"ok": True, **protection.recent_intelligent_decisions(limit=int(request.get("limit") or 50), before=request.get("before"), filters=filters)}, None)
        if action == "protection-intelligent-decision-detail":
            detail = protection.intelligent_decision_detail(str(request.get("decision_id") or ""))
            if detail is None:
                raise ValueError("Intelligent Blocking decision not found")
            return ({"ok": True, "decision": detail}, None)
        if action == "protection-block-detail":
            detail = protection.active_block_detail(str(request.get("ip") or ""))
            if detail is None:
                raise ValueError("Block record not found")
            return ({"ok": True, "block": detail}, None)
        raise ValueError("Unsupported protection action")

    reputation_actions = {
        "reputation-status",
        "reputation-diagnostics",
        "reputation-query",
        "reputation-activity",
        "reputation-ip-detail",
        "reputation-ip-timeline",
        "reputation-provider-health",
        "reputation-filter-values",
    }
    if action in reputation_actions:
        effective_config = load_config(config_path)
        effective_secrets = load_secrets(secrets_path)
        engine = ReputationEngine(
            effective_config.reputation,
            effective_secrets.reputation,
            ReputationStorage(effective_config.data_dir / "control" / "reputation.db"),
        )
        if action == "reputation-status":
            return ({"ok": True, **_reputation_runtime_status(effective_config, effective_secrets)}, None)
        if action == "reputation-diagnostics":
            diagnostics = engine.storage.diagnostics()
            diagnostics["observation_retention_days"] = int(effective_config.reputation.observation_retention_days)
            diagnostics["provider_query_retention_days"] = int(effective_config.reputation.provider_query_retention_days)
            return ({
                "ok": True,
                "mode": "observe_only",
                "observe_only": True,
                "enforcement_enabled": False,
                "diagnostics": diagnostics,
                "provider_status": engine.status(recent_limit=0, include_history=False).get("provider_status", {}),
            }, None)
        if action == "reputation-activity":
            raw_filters = request.get("filters") or {}
            if not isinstance(raw_filters, dict):
                raise ValueError("filters must be an object")
            payload = engine.storage.activity_groups(
                after_id=max(0, int(request.get("after_id") or 0)),
                limit=max(1, min(50, int(request.get("limit") or 50))),
                filters=raw_filters,
            )
            return ({"ok": True, **payload}, None)
        if action == "reputation-ip-detail":
            return ({
                "ok": True,
                "detail": engine.storage.ip_details(request.get("ip")),
            }, None)
        if action == "reputation-ip-timeline":
            return ({
                "ok": True,
                **engine.storage.ip_timeline(
                    request.get("ip"),
                    limit=max(1, min(250, int(request.get("limit") or 100))),
                ),
            }, None)
        if action == "reputation-provider-health":
            return ({"ok": True, **engine.provider_health()}, None)
        if action == "reputation-filter-values":
            return ({
                "ok": True,
                "filters": engine.storage.filter_values(),
                "observe_only": True,
                "enforcement_enabled": False,
            }, None)

        raw_providers = request.get("providers")
        providers: list[str] | None = None
        if raw_providers is not None:
            if not isinstance(raw_providers, list):
                raise ValueError("providers must be a list")
            providers = [str(item).strip().lower() for item in raw_providers]
            unknown = sorted(set(providers) - set(PROVIDERS))
            if unknown:
                raise ValueError(
                    f"Unsupported reputation provider(s): {', '.join(unknown)}"
                )
        result = engine.query_ip(
            request.get("ip"),
            force=bool(request.get("force")),
            providers=providers,
        )
        LOGGER.info(
            "Administrator %s queried reputation for %s using %s",
            str(request.get("actor") or "unknown")[:254],
            result.get("ip"),
            ",".join(result.get("requested_providers") or []),
        )
        return ({"ok": True, "result": result}, None)

    actor = str(request.get("actor") or "unknown")[:254]
    if action == "secret-reveal":
        name = str(request.get("name") or "").strip()
        value = _secret_value(secrets_path, name)
        LOGGER.warning("Administrator %s revealed protected credential field %s", actor, name)
        return ({"ok": True, "name": name, "value": value, "configured": bool(value), "expires_in_seconds": SECRET_REVEAL_SECONDS}, None)

    if action == "notification-test":
        storage = Storage(config.database_path)
        storage.initialize()
        manager = NotificationManager(config.notifications, load_secrets(secrets_path).ntfy, storage)
        ok, detail = manager.test()
        LOGGER.info("Administrator %s requested an ntfy test: success=%s detail=%s", actor, ok, detail)
        if not ok:
            raise ValueError(f"Test notification failed: {detail}")
        return ({"ok": True, "detail": detail}, None)

    if action == "status":
        site_text = site_path.read_text(encoding="utf-8") if site_path.exists() else ""
        effective_config = load_config(config_path)
        effective_secrets = load_secrets(secrets_path)
        notification = _validate_notification_candidate(effective_config, effective_secrets, strict=False)
        reputation = _reputation_runtime_status(
            effective_config,
            effective_secrets,
            include_history=False,
        )
        return ({
            "ok": True,
            "site_toml": site_text,
            "site_path": str(site_path),
            "secrets_path": str(secrets_path),
            "secret_status": _secret_status(secrets_path),
            "linode_config": {
                "enabled": bool(effective_config.linode.enabled),
                "linode_id": int(effective_config.linode.linode_id),
                "firewall_id": int(effective_config.linode.firewall_id),
                "check_interval_seconds": int(effective_config.linode.check_interval_seconds),
                "require_inbound_drop": bool(effective_config.linode.require_inbound_drop),
            },
            "notification_config": notification,
            "reputation_config": reputation["configuration"],
            "reputation_status": reputation["runtime"],
            "landing_page": _landing_status(effective_config, caddy_path=caddy_path, oauth_path=oauth_path),
            "site_mode": oct(stat.S_IMODE(site_path.stat().st_mode)) if site_path.exists() else "missing",
            "secrets_mode": oct(stat.S_IMODE(secrets_path.stat().st_mode)) if secrets_path.exists() else "missing",
        }, None)

    raw_site_text = str(request.get("site_toml") or "")
    updates = request.get("secret_updates") if isinstance(request.get("secret_updates"), dict) else {}
    clear = [str(item) for item in request.get("clear_secrets", []) if str(item)]
    raw_secrets = _read_raw(secrets_path)
    candidate_secrets = _apply_secret_updates(raw_secrets, updates, clear)
    candidate_secret_text = _render_secrets(candidate_secrets)
    landing_change = _prepare_landing_change(request, config=config, site_text=raw_site_text, caddy_path=caddy_path, oauth_path=oauth_path, caddy_binary=caddy_exec, oauth_binary=oauth_exec)
    site_text = str(landing_change["site_text"])
    validation = validate_site_toml(config_path, site_text)
    candidate_config, candidate_secret_model = _load_candidate_configuration(config_path, site_text, candidate_secret_text)
    notification = _validate_notification_candidate(candidate_config, candidate_secret_model)
    reputation = _validate_reputation_candidate(candidate_config, candidate_secret_model)

    if action == "validate":
        return ({
            "ok": True,
            "validation": validation,
            "notification": notification,
            "reputation": reputation,
            "landing_page": landing_change["preflight"],
            "normalized_site_toml": site_text,
            "secret_status": _secret_status(secrets_path),
        }, None)
    if action != "apply":
        raise ValueError("Unsupported admin action")

    origin_host = str(request.get("origin_host") or "").split(":", 1)[0].lower().strip()
    allowed_hosts = [str(value) for value in validation.get("allowed_hosts", [])]
    current_hostname = str(landing_change.get("preflight", {}).get("current_hostname") or "")
    if (
        origin_host
        and not _host_allowed(origin_host, allowed_hosts)
        and (not landing_change.get("changed") or origin_host != current_hostname)
    ):
        raise ValueError("The current dashboard host must remain in web.allowed_hosts")

    transaction_id = uuid.uuid4().hex
    backup_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(backup_dir, 0o700)
    paths = [site_path, secrets_path]
    if landing_change.get("changed"):
        if caddy_path is None or oauth_path is None:
            raise ValueError("Landing-page configuration paths disappeared during apply")
        paths.extend([caddy_path, oauth_path])
    records = [_file_snapshot(path, backup_dir, transaction_id) for path in paths]
    protected_backups = tuple(Path(str(record["backup"])) for record in records if record.get("backup"))
    _prune_old_files(backup_dir, "*.bak", MAX_BACKUP_FILES, protected=protected_backups)
    site_gid = site_path.stat().st_gid if site_path.exists() else config_path.stat().st_gid
    try:
        _atomic_write(site_path, site_text, 0o640, 0, site_gid)
        _atomic_write(secrets_path, candidate_secret_text, 0o600, 0, 0)
        if landing_change.get("changed"):
            if caddy_path is None or oauth_path is None:
                raise RuntimeError("Landing-page configuration paths disappeared during write")
            caddy_stat = caddy_path.stat()
            oauth_stat = oauth_path.stat()
            _atomic_write(caddy_path, str(landing_change["caddy_text"]), stat.S_IMODE(caddy_stat.st_mode), caddy_stat.st_uid, caddy_stat.st_gid)
            _atomic_write(oauth_path, str(landing_change["oauth_text"]), stat.S_IMODE(oauth_stat.st_mode), oauth_stat.st_uid, oauth_stat.st_gid)
    except Exception:
        for record in reversed(records):
            _restore(record)
        raise

    transaction_path = transaction_dir / f"{transaction_id}.json"
    changed_secret_names = sorted(set(name for name, value in updates.items() if str(value).strip()) | set(clear))
    public_url = str(landing_change.get("public_url") or "") if landing_change.get("changed") else ""
    transaction = {
        "transaction_id": transaction_id,
        "state": "pending",
        "created_at": int(time.time()),
        "actor": actor,
        "site_configuration_changed": True,
        "secret_fields_changed": changed_secret_names,
        "notification_configuration": notification,
        "reputation_configuration": reputation,
        "landing_page_changed": bool(landing_change.get("changed")),
        "public_url": public_url,
        "message": "Configuration saved. Caddy, authentication, and EdgeWatch are validating." if landing_change.get("changed") else "Configuration saved. EdgeWatch services are restarting and validating.",
    }
    _write_transaction(transaction_path, transaction)
    service_plan = {"oauth_changed": bool(landing_change.get("changed")), "caddy_changed": bool(landing_change.get("changed")), "public_url": public_url}
    return ({"ok": True, **transaction}, lambda: _restart_and_validate(transaction_path, records, service_plan))


def main() -> None:
    parser = argparse.ArgumentParser(description="EdgeWatch privileged administration helper")
    parser.add_argument("--config", default="/etc/edgewatch/config.toml", type=Path)
    parser.add_argument("--backup-dir", default="/var/backups/edgewatch/admin", type=Path)
    parser.add_argument(
        "--transaction-dir", default="/var/lib/edgewatch/control/admin-transactions", type=Path
    )
    parser.add_argument("--caddy-config", type=Path)
    parser.add_argument("--oauth-config", type=Path)
    parser.add_argument("--caddy-binary", type=Path)
    parser.add_argument("--oauth-binary", type=Path)
    args = parser.parse_args()
    raw = sys.stdin.buffer.readline(MAX_REQUEST_BYTES + 1)
    if len(raw) > MAX_REQUEST_BYTES:
        response, post_action = {"ok": False, "error": "Admin request is too large"}, None
    else:
        try:
            request = json.loads(raw or b"{}")
            if not isinstance(request, dict):
                raise ValueError("Admin request must be a JSON object")
            response, post_action = handle_request(
                request,
                config_path=args.config,
                backup_dir=args.backup_dir,
                transaction_dir=args.transaction_dir,
                caddy_config_path=args.caddy_config,
                oauth_config_path=args.oauth_config,
                caddy_binary=args.caddy_binary,
                oauth_binary=args.oauth_binary,
            )
        except Exception as exc:
            response, post_action = {"ok": False, "error": str(exc)}, None
    encoded = json.dumps(response, separators=(",", ":")).encode("utf-8") + b"\n"
    if len(encoded) > MAX_RESPONSE_BYTES:
        encoded = json.dumps(
            {"ok": False, "error": "Administrative helper response is too large"},
            separators=(",", ":"),
        ).encode("utf-8") + b"\n"
        post_action = None
    try:
        sys.stdout.buffer.write(encoded)
        sys.stdout.buffer.flush()
    except (BrokenPipeError, ConnectionResetError):
        return
    if post_action is not None:
        post_action()


if __name__ == "__main__":
    main()

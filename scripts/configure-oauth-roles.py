#!/usr/bin/env python3
from __future__ import annotations

import argparse
import os
import re
import shlex
import stat
import subprocess  # nosec B404
from contextlib import suppress
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    import tomli as tomllib

COMMON_PATHS = (
    Path("/etc/oauth2-proxy.cfg"),
    Path("/etc/oauth2-proxy/oauth2-proxy.cfg"),
    Path("/etc/oauth2-proxy/oauth2-proxy.toml"),
    Path("/etc/oauth2-proxy/config.cfg"),
)


def systemd_text() -> str:
    chunks: list[str] = []
    for command in (
        ["systemctl", "cat", "oauth2-proxy.service"],
        ["systemctl", "show", "oauth2-proxy.service", "--property=ExecStart", "--value"],
    ):
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=5, check=False)  # nosec B603
        except (OSError, subprocess.SubprocessError):
            continue
        if result.returncode == 0:
            chunks.append(result.stdout)
    return "\n".join(chunks)


def config_paths(text: str) -> list[Path]:
    paths: list[Path] = []
    explicit = os.environ.get("OAUTH2_PROXY_CONFIG", "").strip()
    if explicit:
        paths.append(Path(explicit))
    for match in re.finditer(r"--config(?:=|\s+)([^\s\"']+|\"[^\"]+\"|'[^']+')", text):
        paths.append(Path(match.group(1).strip("\"'")))
    for line in text.splitlines():
        if not line.strip().startswith("EnvironmentFile="):
            continue
        raw = line.split("=", 1)[1].strip().lstrip("-")
        try:
            tokens = shlex.split(raw)
        except ValueError:
            tokens = [raw.strip("\"'")]
        for token in tokens:
            if token:
                candidate = Path(token)
                if candidate.is_file():
                    try:
                        for env_line in candidate.read_text(encoding="utf-8").splitlines():
                            if env_line.startswith("OAUTH2_PROXY_CONFIG="):
                                paths.append(Path(env_line.split("=", 1)[1].strip().strip("\"'")))
                    except OSError:
                        pass
    paths.extend(COMMON_PATHS)
    unique: list[Path] = []
    seen: set[str] = set()
    for path in paths:
        key = str(path)
        if key not in seen and path.is_file():
            seen.add(key)
            unique.append(path)
    return unique


def set_key(text: str, key: str, rendered_value: str) -> str:
    pattern = rf"(?m)^[ \t]*{re.escape(key)}[ \t]*=.*$"
    line = f"{key} = {rendered_value}"
    if re.search(pattern, text):
        return re.sub(pattern, line, text, count=1)
    suffix = "" if text.endswith("\n") else "\n"
    return text + suffix + line + "\n"


def patch(path: Path, backup: Path | None = None) -> bool:
    original = path.read_text(encoding="utf-8")
    try:
        parsed = tomllib.loads(original)
    except tomllib.TOMLDecodeError as exc:
        raise RuntimeError(f"oauth2-proxy configuration is not valid TOML: {exc}") from exc
    provider = str(parsed.get("provider", "")).lower()
    issuer = str(parsed.get("oidc_issuer_url", "")).lower()
    if provider not in {"oidc", "azure", "entra-id"} and "microsoftonline.com" not in issuer:
        raise RuntimeError("oauth2-proxy does not appear to use Microsoft Entra OIDC")
    scopes = [item for item in str(parsed.get("scope", "") or "").split() if item]
    if "offline_access" not in scopes:
        scopes.append("offline_access")
    updated = set_key(original, "set_xauthrequest", "true")
    updated = set_key(updated, "oidc_groups_claim", '"roles"')
    updated = set_key(updated, "scope", repr(" ".join(scopes)))
    updated = set_key(updated, "cookie_refresh", '"45m"')
    if updated == original:
        return False
    st = path.stat()
    if backup:
        backup.parent.mkdir(parents=True, exist_ok=True)
        backup.write_bytes(path.read_bytes())
        os.chmod(backup, stat.S_IMODE(st.st_mode))
    temporary = path.with_name(f".{path.name}.edgewatch-roles.tmp")
    temporary.write_text(updated, encoding="utf-8")
    os.chmod(temporary, stat.S_IMODE(st.st_mode))
    with suppress(PermissionError):
        os.chown(temporary, st.st_uid, st.st_gid)
    tomllib.loads(temporary.read_text(encoding="utf-8"))
    temporary.replace(path)
    return True


def main() -> None:
    parser = argparse.ArgumentParser(description="Configure oauth2-proxy roles and renewable Entra sessions for EdgeWatch")
    parser.add_argument("--config", type=Path)
    parser.add_argument("--backup", type=Path)
    parser.add_argument("--print-path", action="store_true")
    parser.add_argument("--discover-only", action="store_true")
    args = parser.parse_args()
    path = args.config
    if path is None:
        found = config_paths(systemd_text())
        if not found:
            raise SystemExit("Unable to find a TOML oauth2-proxy configuration file")
        path = found[0]
    if args.discover_only:
        print(path)
        return
    changed = patch(path, args.backup)
    if args.print_path:
        print(path)
    print("updated" if changed else "already configured")


if __name__ == "__main__":
    main()

#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

[[ $EUID -eq 0 ]] || { echo "Run with sudo." >&2; exit 1; }
INCLUDE_SECRETS=0
if [[ "${1:-}" == "--include-secrets" ]]; then
  INCLUDE_SECRETS=1
  shift
fi
DESTINATION="${1:-/var/backups/edgewatch}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
CURRENT="${EDGEWATCH_ROOT:-/opt/edgewatch}/current"
CONFIG="${EDGEWATCH_CONFIG_PATH:-/etc/edgewatch/config.toml}"
DEFAULT_DATA="/var/lib/edgewatch"
# Default control coverage includes /var/lib/edgewatch/control/edgewatch-control.db, protection.db, and reputation.db.
DEFAULT_RUNTIME="/run/edgewatch"
STAGING="$(mktemp -d)"
cleanup() { rm -rf -- "$STAGING"; }
trap cleanup EXIT

[[ -x "$CURRENT/venv/bin/python" ]] || { echo "EdgeWatch runtime was not found." >&2; exit 1; }
[[ -f "$CONFIG" ]] || { echo "EdgeWatch configuration was not found: $CONFIG" >&2; exit 1; }
mapfile -t RESOLVED < <(
  PYTHONPATH="$CURRENT" "$CURRENT/venv/bin/python" - "$CONFIG" <<'PY'
import sys
from edgewatch.config import load_config
config = load_config(sys.argv[1])
print(config.data_dir)
print(config.site_config_path)
print(config.secrets_path)
print(config.runtime_dir)
PY
)
(( ${#RESOLVED[@]} == 4 )) || { echo "EdgeWatch paths could not be resolved." >&2; exit 1; }
DATA="${RESOLVED[0]:-$DEFAULT_DATA}"
SITE_CONFIG="${RESOLVED[1]:-/etc/edgewatch/site.toml}"
SECRETS_CONFIG="${RESOLVED[2]:-/etc/edgewatch/secrets.toml}"
RUNTIME="${RESOLVED[3]:-$DEFAULT_RUNTIME}"

install -d -m 0700 -o root -g root "$DESTINATION"
install -d -m 0700 \
  "$STAGING/etc/edgewatch" \
  "$STAGING/var/lib/edgewatch" \
  "$STAGING/var/lib/edgewatch/control" \
  "$STAGING/opt/edgewatch/current"

if [[ -f "$CONFIG" ]]; then
  cp -a "$CONFIG" "$STAGING/etc/edgewatch/config.toml"
fi
if [[ -f "$SITE_CONFIG" ]]; then
  cp -a "$SITE_CONFIG" "$STAGING/etc/edgewatch/site.toml"
fi
if [[ $INCLUDE_SECRETS -eq 1 && -f "$SECRETS_CONFIG" ]]; then
  cp -a "$SECRETS_CONFIG" "$STAGING/etc/edgewatch/secrets.toml"
fi
if [[ -f "$RUNTIME/latest.json" ]]; then
  cp -a "$RUNTIME/latest.json" "$STAGING/var/lib/edgewatch/"
fi

PYTHONPATH="$CURRENT" "$CURRENT/venv/bin/python" - "$DATA" "$STAGING/var/lib/edgewatch" <<'PY'
from pathlib import Path
import os
import sqlite3
import stat
import sys

source_root = Path(sys.argv[1])
destination_root = Path(sys.argv[2])
for pattern in ("*.db", "control/*.db"):
    for source_path in sorted(source_root.glob(pattern)):
        if not source_path.is_file():
            continue
        relative = source_path.relative_to(source_root)
        destination_path = destination_root / relative
        destination_path.parent.mkdir(parents=True, exist_ok=True)
        source = sqlite3.connect(
            f"file:{source_path}?mode=ro", uri=True, timeout=30.0
        )
        destination = sqlite3.connect(destination_path, timeout=30.0)
        try:
            source.backup(destination)
        finally:
            destination.close()
            source.close()
        source_stat = source_path.stat()
        os.chmod(destination_path, stat.S_IMODE(source_stat.st_mode))
        os.chown(destination_path, source_stat.st_uid, source_stat.st_gid)
PY

cp -a "$CURRENT/deploy" "$STAGING/opt/edgewatch/current/"
cp -a "$CURRENT/VERSION" "$STAGING/opt/edgewatch/current/"
if [[ -f "$CURRENT/REVISION" ]]; then
  cp -a "$CURRENT/REVISION" "$STAGING/opt/edgewatch/current/"
fi
cat > "$STAGING/BACKUP_METADATA.txt" <<META
created_utc=$STAMP
active_release=$(readlink -f -- "$CURRENT")
config_path=$CONFIG
site_config_path=$SITE_CONFIG
secrets_path=$SECRETS_CONFIG
data_dir=$DATA
secrets_included=$INCLUDE_SECRETS
archive_security=unencrypted_root_only_mode_0600
META

archive="$DESTINATION/edgewatch-$STAMP.tar.gz"
tar --create --gzip --file "$archive" --directory "$STAGING" .
chmod 0600 "$archive"
chown root:root "$archive"
if [[ $INCLUDE_SECRETS -eq 1 ]]; then
  echo "WARNING: This unencrypted archive contains EdgeWatch secrets. Protect it accordingly." >&2
fi
echo "$archive"

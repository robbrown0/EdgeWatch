#!/usr/bin/env bash
# Full, fresh-server installer. Never run compact-delta upgrade logic here.
set -Eeuo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BASE_DIR=/opt/edgewatch
CONFIG_DIR=/etc/edgewatch
DATA_DIR=/var/lib/edgewatch
CURRENT_LINK="$BASE_DIR/current"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
PREFLIGHT=0
SKIP_PACKAGES=0
OPTIONAL=1
for arg in "$@"; do
  case "$arg" in
    --preflight-only) PREFLIGHT=1 ;;
    --skip-system-packages) SKIP_PACKAGES=1 ;;
    --no-install-optional-dependencies) OPTIONAL=0 ;;
    *) echo "Usage: sudo bash scripts/install.sh [--preflight-only] [--skip-system-packages] [--no-install-optional-dependencies]" >&2; exit 2 ;;
  esac
done
log() { printf '\n[edgewatch] %s\n' "$*"; }
fail() { log "ERROR: $*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || fail 'Run with sudo.'
# shellcheck source=/dev/null
. /etc/os-release
[[ "$ID" == ubuntu && "$VERSION_ID" =~ ^(22\.04|24\.04)$ ]] || fail 'Supported platforms: Ubuntu 22.04 and 24.04.'
[[ ! -e "$CURRENT_LINK" && ! -L "$CURRENT_LINK" ]] || fail 'An EdgeWatch deployment already exists. This full installer is for new servers; it will not overwrite an existing deployment.'
UNIT_NAMES=(edgewatch-agent.service edgewatch-web.service edgewatch-monitor-users.service edgewatch-admin.socket edgewatch-admin@.service edgewatch-attribution.socket edgewatch-attribution@.service edgewatch-geoip-update.service edgewatch-geoip-update.timer)
for unit in "${UNIT_NAMES[@]}"; do
  [[ ! -e "/etc/systemd/system/$unit" ]] || fail "Existing unit $unit found; refusing to overwrite it."
done
[[ ! -d "$DATA_DIR" ]] || fail 'Existing EdgeWatch data directory found; use the documented upgrade procedure.'
[[ -f "$ROOT_DIR/edgewatch/build.py" && -f "$ROOT_DIR/requirements.lock" ]] || fail 'Incomplete source package.'
if [[ -f "$ROOT_DIR/MANIFEST.sha256" ]]; then
  (cd "$ROOT_DIR" && sha256sum --quiet -c MANIFEST.sha256) || fail 'Package manifest verification failed.'
fi
BUILD="$(PYTHONPATH="$ROOT_DIR" python3 -c 'from edgewatch.build import BUILD; print(BUILD)')"
CACHE_KEY="$(PYTHONPATH="$ROOT_DIR" python3 -c 'from edgewatch.build import ASSET_CACHE_KEY; print(ASSET_CACHE_KEY)')"
VERSION="$(tr -d '[:space:]' < "$ROOT_DIR/VERSION")"
REVISION="$(tr -d '[:space:]' < "$ROOT_DIR/REVISION")"
[[ "$BUILD" == "$VERSION $REVISION" && "$CACHE_KEY" == "${VERSION}-${REVISION,,}" ]] || fail 'Inconsistent build identity.'
python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)' || fail 'Python 3.10+ is required.'
[[ -d /run/systemd/system ]] || fail 'A running systemd host is required.'
log "Full-install preflight passed for $BUILD. Existing deployments are unchanged."
if (( PREFLIGHT )); then exit 0; fi

RELEASE_DIR="$BASE_DIR/releases/${CACHE_KEY}-${STAMP}"
SWITCHED=0
UNITS_TOUCHED=0
DATA_CREATED=0
NODE_ARCHIVE=""
RELEASE_CREATED=0
CREATED_CONFIGS=()
rollback() {
  local code=$?
  trap - EXIT
  if (( code != 0 )); then
    log 'Installation failed; removing only this attempted fresh installation.'
    if (( UNITS_TOUCHED )); then
      systemctl disable --now edgewatch-agent.service edgewatch-web.service edgewatch-monitor-users.service edgewatch-admin.socket edgewatch-attribution.socket 2>/dev/null || true
      for unit in "${UNIT_NAMES[@]}"; do rm -f "/etc/systemd/system/$unit"; done
      systemctl daemon-reload || true
    fi
    if (( SWITCHED )); then rm -f "$CURRENT_LINK"; fi
    if (( RELEASE_CREATED )); then rm -rf -- "$RELEASE_DIR"; fi
    if (( DATA_CREATED )); then rm -rf -- "$DATA_DIR"; fi
    for file in "${CREATED_CONFIGS[@]}"; do rm -f -- "$file"; done
  fi
  [[ -z "$NODE_ARCHIVE" ]] || rm -f -- "$NODE_ARCHIVE"
  exit "$code"
}
trap rollback EXIT
if (( ! SKIP_PACKAGES )); then
  log 'Installing Ubuntu runtime packages'
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq python3 python3-venv python3-pip nodejs curl ca-certificates xz-utils iproute2 wireguard-tools ufw apparmor-utils nftables
  if (( OPTIONAL )); then
    apt-get install -y -qq conntrack || log 'Optional conntrack unavailable: forwarded-flow visibility is reduced.'
    if apt-cache show geoipupdate >/dev/null 2>&1; then apt-get install -y -qq geoipupdate || log 'Optional GeoIP updater unavailable.'; fi
  fi
fi
for required in python3 curl ip nft systemctl runuser; do command -v "$required" >/dev/null || fail "Missing command: $required"; done
command -v conntrack >/dev/null || log 'Conntrack is unavailable; zero forwarded flows may mean reduced visibility.'
getent group edgewatch >/dev/null || groupadd --system edgewatch
id edgewatch >/dev/null 2>&1 || useradd --system --gid edgewatch --home-dir "$DATA_DIR" --shell /usr/sbin/nologin edgewatch
install -d -o root -g edgewatch -m 0750 "$BASE_DIR" "$BASE_DIR/releases" "$CONFIG_DIR"
install -d -o root -g root -m 0700 /var/backups/edgewatch
install -d -o root -g edgewatch -m 0770 "$DATA_DIR"
DATA_CREATED=1
install -d -o edgewatch -g edgewatch -m 0770 "$DATA_DIR/control"
install -d -o root -g root -m 0755 /var/lib/GeoIP
install -d -o root -g edgewatch -m 0750 "$RELEASE_DIR"
RELEASE_CREATED=1
log 'Preparing the complete immutable application tree'
# Copy only the release payload, never local Git, environments or runtime state.
if [[ -d "$ROOT_DIR/.github" ]]; then cp -a "$ROOT_DIR/.github" "$RELEASE_DIR/"; fi
for item in edgewatch deploy scripts tests licenses docs; do cp -a "$ROOT_DIR/$item" "$RELEASE_DIR/"; done
find "$ROOT_DIR" -maxdepth 1 -type f \( -name '*.md' -o -name '*.txt' -o -name '*.toml' -o -name 'VERSION' -o -name 'REVISION' -o -name 'LICENSE' -o -name '.gitignore' -o -name 'requirements.lock' -o -name 'BUILD_METADATA.json' -o -name '*MANIFEST.sha256' \) -exec cp -t "$RELEASE_DIR" {} +
find "$RELEASE_DIR" -type d -name __pycache__ -prune -exec rm -rf {} +
find "$RELEASE_DIR" -type d -exec chmod 0750 {} +
find "$RELEASE_DIR" -type f -exec chmod 0640 {} +
chmod 0750 "$RELEASE_DIR/scripts"/*.sh "$RELEASE_DIR/scripts"/*.py
python3 -m venv "$RELEASE_DIR/venv"
"$RELEASE_DIR/venv/bin/python" -m pip install --disable-pip-version-check --no-cache-dir --no-deps -r "$RELEASE_DIR/requirements.lock"
"$RELEASE_DIR/venv/bin/python" -m pip check
chown -R root:edgewatch "$RELEASE_DIR"
# Jammy's system Node.js is too old for the frontend acceptance suite.
# Install a checksum-pinned official Node only inside this release when needed.
node_major="$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)"
if (( node_major < 18 )); then
  case "$(uname -m)" in
    x86_64) node_arch=x64; node_sha=cdeb8670a0c81f51b4dc4ac61919f9b1ad917b304bf8221eb939570663d240f8 ;;
    aarch64) node_arch=arm64; node_sha=2babb9eb5264860d540849f4b064a6fbdebcdc323657d9d382ce23d313fd5e09 ;;
    *) fail 'Install Node.js 18+ before using this architecture.' ;;
  esac
  log 'Provisioning release-local Node.js 22.23.5 for frontend validation'
  NODE_ARCHIVE="$(mktemp)"
  curl --proto '=https' --tlsv1.2 --fail --location --retry 3 --max-time 180 \
    "https://nodejs.org/dist/v22.23.5/node-v22.23.5-linux-${node_arch}.tar.xz" -o "$NODE_ARCHIVE"
  printf '%s  %s\n' "$node_sha" "$NODE_ARCHIVE" | sha256sum --check --status || fail 'Node.js archive checksum mismatch.'
  install -d -o root -g edgewatch -m 0750 "$RELEASE_DIR/tools/node"
  tar -xJf "$NODE_ARCHIVE" --no-same-owner --strip-components=1 -C "$RELEASE_DIR/tools/node" \
    "node-v22.23.5-linux-${node_arch}/bin/node" "node-v22.23.5-linux-${node_arch}/LICENSE"
  rm -f -- "$NODE_ARCHIVE"
  NODE_ARCHIVE=""
  chown -R root:edgewatch "$RELEASE_DIR/tools"
  export PATH="$RELEASE_DIR/tools/node/bin:$PATH"
fi
command -v node >/dev/null || fail 'Node.js is required for validation.'

log 'Validating the extracted application before activation'
(cd "$RELEASE_DIR" && PYTHONWARNINGS=error::ResourceWarning PYTHONPATH=. venv/bin/python -m unittest discover -s tests -q)
"$RELEASE_DIR/venv/bin/python" -m compileall -q "$RELEASE_DIR/edgewatch" "$RELEASE_DIR/tests"
for script in "$RELEASE_DIR"/scripts/*.sh; do bash -n "$script"; done
for script in "$RELEASE_DIR"/edgewatch/static/*.js; do node --check "$script"; done
bash "$RELEASE_DIR/scripts/verify-units.sh"

for config_name in config.toml site.toml secrets.toml; do
  destination="$CONFIG_DIR/$config_name"
  if [[ ! -e "$destination" ]]; then
    if [[ "$config_name" == secrets.toml ]]; then
      install -o root -g root -m 0600 "$RELEASE_DIR/deploy/$config_name" "$destination"
    else
      install -o root -g edgewatch -m 0640 "$RELEASE_DIR/deploy/$config_name" "$destination"
    fi
    CREATED_CONFIGS+=("$destination")
  fi
  install -o root -g edgewatch -m 0640 "$RELEASE_DIR/deploy/$config_name" "$destination.$CACHE_KEY.example"
done
# Neutral config only: discover the host interface without copying deployment identity.
if [[ " ${CREATED_CONFIGS[*]} " == *" $CONFIG_DIR/config.toml "* ]]; then
  interface="$(ip -j route show default | python3 -c 'import json,sys; rows=json.load(sys.stdin); print(rows[0].get("dev","eth0") if rows else "eth0")')"
  "$RELEASE_DIR/venv/bin/python" - "$CONFIG_DIR/config.toml" "$interface" <<'PY'
from pathlib import Path
import re, sys
path = Path(sys.argv[1])
interface = sys.argv[2]
if not re.fullmatch(r'[a-zA-Z0-9_.:@-]{1,64}', interface):
    raise SystemExit('Invalid primary interface')
path.write_text(path.read_text().replace('primary_interface = "eth0"', f'primary_interface = "{interface}"'))
PY
fi
chown root:edgewatch "$CONFIG_DIR/config.toml" "$CONFIG_DIR/site.toml"
chmod 0640 "$CONFIG_DIR/config.toml" "$CONFIG_DIR/site.toml"
chown root:root "$CONFIG_DIR/secrets.toml"
chmod 0600 "$CONFIG_DIR/secrets.toml"
runuser -u edgewatch -- test ! -r "$CONFIG_DIR/secrets.toml" || fail 'Web account can read protected secrets.'
PYTHONPATH="$RELEASE_DIR" "$RELEASE_DIR/venv/bin/python" - "$CONFIG_DIR/config.toml" <<'PY'
import sys
from edgewatch.config import load_config, load_secrets
config = load_config(sys.argv[1])
load_secrets(config.secrets_path)
if config.bind_host not in {'127.0.0.1', '::1'}:
    raise SystemExit('The dashboard must bind to loopback')
PY
log 'Installing administration and read-only attribution sockets with hardened services'
UNITS_TOUCHED=1
for unit in "${UNIT_NAMES[@]}"; do install -o root -g root -m 0644 "$RELEASE_DIR/deploy/$unit" "/etc/systemd/system/$unit"; done
ln -s "$RELEASE_DIR" "$CURRENT_LINK.new"
mv -Tf "$CURRENT_LINK.new" "$CURRENT_LINK"
SWITCHED=1
systemctl daemon-reload
systemctl enable edgewatch-agent.service edgewatch-web.service edgewatch-monitor-users.service edgewatch-admin.socket edgewatch-attribution.socket
systemctl restart edgewatch-admin.socket edgewatch-attribution.socket edgewatch-agent.service edgewatch-web.service edgewatch-monitor-users.service
log "Waiting for $BUILD and a fresh successful connection-intelligence snapshot"
healthy=0
for _attempt in {1..90}; do
  if PYTHONPATH="$CURRENT_LINK" "$CURRENT_LINK/venv/bin/python" "$CURRENT_LINK/scripts/verify-install.py" --quiet; then healthy=1; break; fi
  sleep 1
done
if (( ! healthy )); then
  PYTHONPATH="$CURRENT_LINK" "$CURRENT_LINK/venv/bin/python" "$CURRENT_LINK/scripts/verify-install.py" || true
  journalctl -u edgewatch-agent -u edgewatch-web -n 40 --no-pager || true
  systemctl --no-pager --full status edgewatch-agent edgewatch-web edgewatch-monitor-users edgewatch-admin.socket edgewatch-attribution.socket || true
  fail 'The new installation failed acceptance checks.'
fi
runuser -u edgewatch -- env PYTHONPATH="$CURRENT_LINK" "$CURRENT_LINK/venv/bin/python" "$CURRENT_LINK/scripts/check-admin-socket.py"
trap - EXIT
log "EdgeWatch $BUILD is installed and locally verified."
cat <<'SUMMARY'
The dashboard is loopback-only at http://127.0.0.1:8765.
Next: follow INSTALL.md to configure Caddy, oauth2-proxy and Microsoft Entra
roles, the public allowed hostname, and any optional integrations.
Do not expose ports 8765, 8766 or 4180 to the Internet.
No Caddy, identity-provider, firewall policy or DNS configuration was changed.
SUMMARY

#!/usr/bin/env bash
set -euo pipefail
if [[ "$(id -u)" != 0 ]]; then
  echo "Run with sudo to install the optional Callcentric SIP and speech runtime." >&2
  exit 1
fi
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-remove baresip-core espeak-ng
if systemctl cat edgewatch-web.service >/dev/null 2>&1; then
  install -d -m 0755 /etc/systemd/system/edgewatch-web.service.d
  cat > /etc/systemd/system/edgewatch-web.service.d/callcentric-network.conf <<'UNIT'
[Service]
# Unprivileged interface discovery for the SIP endpoint.
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
UNIT
  systemctl daemon-reload
  echo "Restart edgewatch-web.service to apply the SIP network permission."
fi
echo "Callcentric runtime installed. Calling remains disabled until configured in EdgeWatch Administration."

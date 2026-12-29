#!/usr/bin/env bash
set -euo pipefail
if [[ "$(id -u)" != 0 ]]; then
  echo "Run with sudo to install the optional Callcentric SIP and speech runtime." >&2
  exit 1
fi
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-remove baresip-core espeak-ng
echo "Callcentric runtime installed. Calling remains disabled until configured in EdgeWatch Administration."

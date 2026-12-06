#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
command -v systemd-analyze >/dev/null 2>&1 || {
  echo "systemd-analyze is not available; unit verification skipped." >&2
  exit 0
}

staging="$(mktemp -d)"
cleanup() { rm -rf -- "$staging"; }
trap cleanup EXIT

shopt -s nullglob
services=("$ROOT_DIR"/deploy/*.service)
timers=("$ROOT_DIR"/deploy/*.timer)
sockets=("$ROOT_DIR"/deploy/*.socket)

for unit in "${services[@]}"; do
  sed -E 's#^ExecStart=.*#ExecStart=/bin/true#' "$unit" > "$staging/$(basename "$unit")"
done
((${#timers[@]} == 0)) || cp -- "${timers[@]}" "$staging/"
((${#sockets[@]} == 0)) || cp -- "${sockets[@]}" "$staging/"

staged_units=("$staging"/*.service "$staging"/*.timer "$staging"/*.socket)
if ((${#staged_units[@]} == 0)); then
  echo "No systemd units found to verify." >&2
  exit 0
fi

systemd-analyze verify "${staged_units[@]}"

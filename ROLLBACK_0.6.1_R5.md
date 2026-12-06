# Roll Back EdgeWatch 0.6.1 R5

## Automatic rollback

If R5 activation, restart, readiness, rendered identity, Viewer API, or role validation fails, the installer atomically restores the exact prior R2 symlink, restarts the web service, and waits for exact R2 health identity.

A transient connection refusal during R2 startup is retried for up to 90 seconds. The installer no longer declares rollback failure merely because Uvicorn has not bound port 8765 immediately after `systemctl restart`.

## Manual rollback

Identify the active release and retained R2 directories:

```bash
sudo readlink -f /opt/edgewatch/current

sudo find /opt/edgewatch/releases \
  -mindepth 1 \
  -maxdepth 1 \
  -type d \
  -print
```

Verify the selected R2 release:

```bash
sudo sh -c '
cat /opt/edgewatch/releases/<R2-release-directory>/VERSION
cat /opt/edgewatch/releases/<R2-release-directory>/REVISION
'
```

Expected values are `0.6.1` and `R2`.

Switch atomically and restart:

```bash
sudo ln -s \
  /opt/edgewatch/releases/<R2-release-directory> \
  /opt/edgewatch/.current-r2-rollback

sudo mv -Tf \
  /opt/edgewatch/.current-r2-rollback \
  /opt/edgewatch/current

sudo systemctl restart edgewatch-web.service
```

Wait for readiness:

```bash
healthy=0

for attempt in $(seq 1 90); do
  health="$(curl -fsS --max-time 2 \
    http://127.0.0.1:8765/healthz 2>/dev/null || true)"

  case "$health" in
    *'"revision":"R2"'*'"build":"0.6.1 R2"'*)
      printf '%s\n' "$health"
      healthy=1
      break
      ;;
  esac

  sleep 1
done

if [ "$healthy" -ne 1 ]; then
  sudo systemctl status edgewatch-web.service --no-pager -l || true
  sudo journalctl -u edgewatch-web.service --since "10 minutes ago" --no-pager || true
fi
```

## Data and configuration

R5 performs no database, OAuth, Caddy, systemd, GeoIP, map-data, configuration, or secrets migration. Normal rollback therefore requires only the release symlink switch and web-service restart.

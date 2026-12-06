# EdgeWatch 0.6.1 R1 diagnostics

## Build identity

```bash
curl -fsS http://127.0.0.1:8765/healthz | python3 -m json.tool
sudo cat /opt/edgewatch/current/BUILD_METADATA.json
```

The values must agree on `0.6.1`, `R1`, `0.6.1 R1`, and `0.6.1-r1`.

## Loaded asset references

```bash
curl -fsS   -H 'X-Auth-Request-Email: verify@example.invalid'   -H 'X-Auth-Request-Groups: EdgeWatch.Viewer'   http://127.0.0.1:8765/ |   grep -E 'viewer-dashboard-0\.6\.1-r1|[?&]v=0\.6\.1-r1'
```

## Services and databases

```bash
sudo systemctl status edgewatch-agent edgewatch-web edgewatch-monitor-users edgewatch-admin.socket --no-pager
sudo sqlite3 /var/lib/edgewatch/control/protection.db 'PRAGMA quick_check;'
sudo sqlite3 /var/lib/edgewatch/control/reputation.db 'PRAGMA quick_check;'
```

# EdgeWatch 0.5.9 R14 Diagnostics Guide

The Administration Provider Health view is the preferred routine diagnostic surface. The SQLite database remains available for read-only inspection.

```bash
DB=/var/lib/edgewatch/control/reputation.db
sudo sqlite3 "$DB" 'PRAGMA integrity_check;'
sudo sqlite3 "$DB" "SELECT name, (SELECT COUNT(*) FROM pragma_table_info(name)) AS columns FROM sqlite_master WHERE type='table' ORDER BY name;"
sudo sqlite3 "$DB" "SELECT observation_source, COUNT(*) FROM reputation_observations GROUP BY observation_source ORDER BY 2 DESC;"
sudo sqlite3 "$DB" "SELECT provider, status, COUNT(*) FROM reputation_provider_results GROUP BY provider, status ORDER BY provider, status;"
sudo sqlite3 "$DB" "SELECT provider, outcome, COUNT(*) FROM reputation_lookup_events GROUP BY provider, outcome ORDER BY provider, outcome;"
sudo sqlite3 "$DB" "SELECT queue_depth, oldest_queued_at, processed_total, last_processed_at, last_cleanup_at FROM reputation_runtime_state WHERE singleton=1;"
sudo sqlite3 "$DB" "SELECT key, value FROM reputation_metadata ORDER BY key;"
sudo du -h "$DB"
```

Application checks:

```bash
curl -fsS http://127.0.0.1:8765/healthz && echo
systemctl is-active edgewatch-agent edgewatch-web edgewatch-monitor-users
journalctl -u edgewatch-agent -u edgewatch-web --since '15 minutes ago' --no-pager
```

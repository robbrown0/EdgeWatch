# EdgeWatch 0.5.9 R13 Manual Reputation Validation

These commands are safe for an interactive SSH session and contain no unguarded shell exit.

## 1. Confirm active R13

```bash
readlink -f /opt/edgewatch/current
cat /opt/edgewatch/current/VERSION
cat /opt/edgewatch/current/REVISION
curl -fsS http://127.0.0.1:8765/healthz; printf '\n'
```

Expected: version 0.5.9, revision R13, build 0.5.9 R13.

## 2. Confirm services

```bash
systemctl is-active edgewatch-agent edgewatch-web edgewatch-monitor-users edgewatch-admin.socket
```

Expected: each installed unit reports active.

## 3. Confirm migration and diagnostics

```bash
sudo -u edgewatch env PYTHONPATH=/opt/edgewatch/current \
  /opt/edgewatch/current/venv/bin/python \
  /opt/edgewatch/current/scripts/reputation-diagnostics.py --json
```

Expected: observe_only, enforcement false, and diagnostics including direction, provider status, query counts, cache counts, eligibility, database size, and observation dates.

## 4. Inspect schema safely

```bash
DB=/var/lib/edgewatch/control/reputation.db
sudo sqlite3 "$DB" ".tables"
sudo sqlite3 -header -column "$DB" "PRAGMA table_info(reputation_observations);"
```

Expected: reputation_observations and reputation_lookup_events exist with the documented fields.

## 5. Query a residential IPv4

Use Administration, Reputation Providers, Test an IP. Enter an IPv4 address you own or are authorized to test. Do not use an address merely assumed to be residential.

Expected: eligible providers are queried or served from cache, score direction is labeled, and the manual observation is informational only.

## 6. Query a known malicious IPv4

Use a provider-published test or documentation address when available. Avoid probing an active malicious host.

Expected: provider evidence is shown without claiming EdgeWatch was attacked. One malicious provider alone uses single-provider wording.

## 7. Observe an IPv6 address

Use Administration to query a routable IPv6 address you are authorized to test.

Expected: GreyNoise shows not_applicable with summary Provider does not support IPv6 lookups.

## 8. Confirm GreyNoise was not called for IPv6

```bash
DB=/var/lib/edgewatch/control/reputation.db
sudo sqlite3 -header -column "$DB" "
SELECT provider, ip, address_family, status, error
FROM reputation_provider_results
WHERE provider='greynoise' AND address_family=6
ORDER BY checked_at DESC LIMIT 10;"
```

Expected: status not_applicable and an empty error.

## 9. Confirm query counts match external calls

```bash
sudo sqlite3 -header -column "$DB" "
SELECT provider, date(queried_at,'unixepoch') AS day_utc, COUNT(*) AS external_calls
FROM reputation_provider_queries
GROUP BY provider, day_utc
ORDER BY day_utc DESC, provider;"
```

Expected: no GreyNoise IPv6 query-history row.

## 10. Confirm outbound is ineligible

```bash
sudo sqlite3 -header -column "$DB" "
SELECT ip, direction, observation_source, local_port, remote_port,
       security_relevance, enforcement_eligible, eligibility_reason
FROM reputation_observations
JOIN reputation_ips USING(ip)
WHERE direction='outbound'
ORDER BY observed_at DESC LIMIT 20;"
```

Expected: outbound_dependency and enforcement_eligible 0.

## 11. Confirm inbound service context

```bash
sudo sqlite3 -header -column "$DB" "
SELECT ip, direction, service_name, local_port, remote_port,
       security_relevance, enforcement_eligible
FROM reputation_observations
JOIN reputation_ips USING(ip)
WHERE direction='inbound'
ORDER BY observed_at DESC LIMIT 20;"
```

Expected: configured service context where available. Potential eligibility does not imply enforcement.

## 12. Confirm manual lookup is informational

```bash
sudo sqlite3 -header -column "$DB" "
SELECT o.ip, o.direction, o.observation_source, i.security_relevance,
       i.enforcement_eligible, i.eligibility_reason
FROM reputation_observations o
JOIN reputation_ips i USING(ip)
WHERE o.observation_source='manual_query'
ORDER BY o.observed_at DESC LIMIT 20;"
```

Expected: manual direction, manual_lookup relevance, enforcement_eligible 0 unless the same IP was later independently correlated with qualifying inbound evidence.

## 13. Confirm unknown direction is ineligible

```bash
sudo sqlite3 -header -column "$DB" "
SELECT ip, security_relevance, enforcement_eligible, eligibility_reason
FROM reputation_ips
WHERE security_relevance='unknown_context'
ORDER BY last_observed DESC LIMIT 20;"
```

Expected: enforcement_eligible 0 and an explicit reason.

## 14. Confirm caching

Run the same manual lookup twice without forced refresh, then compare provider query counts.

Expected: the second lookup is cached and does not consume quota.

## 15. Confirm forced refresh

Select Force provider refresh for a supported, configured address family.

Expected: only eligible providers consume quota. Unsupported providers remain not_applicable.

## 16. Confirm reputation creates no block

```bash
PDB=/var/lib/edgewatch/control/protection.db
BEFORE=$(sudo sqlite3 "$PDB" "SELECT COUNT(*) FROM blocks;")
printf 'Protection blocks before validation: %s\n' "$BEFORE"
sleep 2
AFTER=$(sudo sqlite3 "$PDB" "SELECT COUNT(*) FROM blocks;")
printf 'Protection blocks after validation: %s\n' "$AFTER"
```

Expected: reputation activity does not add, modify, or remove a block. Normal protection activity may independently affect this table, so correlate timestamps before drawing conclusions.

## 17. Confirm Administration theme

Open Administration at desktop and narrow widths. Verify provider cards, inputs, selects, buttons, toggles, status states, validation messages, long errors, wrapping, hover, keyboard focus, disabled controls, and masked credentials match the other Administration panels.

## 18. Confirm rollback capability

Review the preserved R12 release and backup before testing in a maintenance window.

```bash
find /opt/edgewatch/releases -maxdepth 1 -mindepth 1 -type d -name '0.5.9-*' -printf '%T@ %p\n' | sort -n
find /var/backups/edgewatch -maxdepth 2 -type f -printf '%TY-%Tm-%Td %TH:%TM %p\n' | sort -r | head -30
```

Expected: the pre-upgrade R12 release and backup are present. Use the documented rollback procedure rather than changing the symlink while services are running.

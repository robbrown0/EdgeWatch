# EdgeWatch 0.5.7 release notes

EdgeWatch 0.5.7 adds live operations and dependency intelligence without introducing new event retention, request history, or additional polling.

## Added

- Current platform summary for availability, user impact, active threat patterns, and capacity
- Dependency-aware checks for systemd services, configured endpoints, TLS, WireGuard peers, topology services, DNS, Linode Cloud Firewall, local GeoIP, local map assets, disk, inodes, and memory
- Explanations of likely impact and suggested checks for each current operational issue
- Clickable live dependency topology nodes with current status and drill-down detail
- Explicit snapshot contract declaring `scope = current_snapshot_only` and `storage_impact = none`

## Changed

- The topology view now prefers collector-generated dependency state rather than independently reconstructing status in the browser
- The dashboard cache version and runtime version are 0.5.7
- Upgrade validation requires a fresh 0.5.7 snapshot containing the operations contract

## Release-engineering safeguards

- Full unit suite runs as both root and the unprivileged web service account before activation
- Runtime source and browser assets are opened as the service account before activation
- The FastAPI application factory is created as the service account before activation
- Activation validates the actual health and snapshot endpoints
- Failed activation automatically restores the prior immutable release
- The installer supports an isolated simulated-install harness used during release testing

## Storage and privacy boundary

Version 0.5.7 does not add database tables, raw request retention, log ingestion, request bodies, cookies, authorization values, packet payloads, or new polling loops. Operations intelligence is calculated from the current EdgeWatch snapshot and local packaged files.

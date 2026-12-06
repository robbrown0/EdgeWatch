## 0.6.1 R9 — complete public distribution, 2026-12-06

- Reconciled deployed R9 application and subsequent deployed dashboard/integration fixes with GitHub.
- Added a fresh-server Ubuntu installer, full source/archive packaging, exact-build acceptance, required sockets, and first-install failure cleanup.
- Removed embedded deployment names and optional upstream addresses; integrations require explicit configuration.
- Added integration/privacy/package coverage and clean Ubuntu 22.04/24.04 installation and failure-cleanup release gates.
- Updated installation, release and usage documentation and product website.

# Changelog

## 0.6.1 R1

- Added EdgeWatch Connections and Viewer-safe connection intelligence.
- Synchronized map, card, marker, badge, detail, activity, and legend state styling.
- Separated connection direction from status color.
- Added read-only Edge Protection and Recent Protection Activity.
- Centralized build metadata and static asset cache identity.
- Preserved R6 Intelligent Blocking behavior and configuration without new enforcement logic.

## 0.5.9 R12 - 2026-07-15

### Added

- Passive IP reputation probe for public addresses already observed by EdgeWatch
- Administration configuration for AbuseIPDB, GreyNoise, Spamhaus, and VirusTotal
- Manual saved-configuration reputation query tool
- Dedicated reputation database and explainable `edgewatch-reputation-v1` score
- Provider cache, error cache, local daily request limits, and a bounded background queue

### Changed

- Revision-specific assets, build metadata, health metadata, manifests, and tests now report R12
- The agent records observed public IPs and enriches only missing or stale provider results
- Provider request accounting is pruned to keep the rate-limit ledger bounded

### Security

- Reputation remains observation-only and disabled by default
- No main-dashboard reputation display is added
- No reputation result can create or influence an IP block in R12
- Provider credentials remain in the protected secrets file and are never returned in normal Administration status
- Fixed HTTPS provider endpoints, response-size limits, timeouts, cache controls, and local request limits constrain external lookups

## 0.5.9 R11 - 2026-07-14

### Added

- Production-shaped regression coverage for multiline private-site TOML and multiple public and tunnel URL checks
- Browser acceptance coverage for popup-free credential reveal and full-value click selection
- Installer migration and rollback coverage for the temporary Caddy-log systemd drop-in

### Changed

- Consolidated the R10 fixed3 package and all post-installation corrections into one immutable R11 release
- Integrated `/var/log/caddy` into the primary hardened administration unit
- Stored credential display now uses a full-width read-only selectable field
- Landing hostname changes now update the matching EdgeWatch public URL check

### Fixed

- Caddy validation failing inside the hardened administration sandbox when file logging was configured
- Multiline TOML array normalization leaving orphaned lines and producing invalid configuration
- The existing EdgeWatch public URL check continuing to monitor the old landing hostname
- Redundant confirmation popup before revealing an already authorized stored credential
- Difficult full-value selection on touch and tablet browsers

### Security

- Credential reveal remains administrator-only, audited, allow-listed, read-only, and automatically remasked
- The privileged helper receives only the additional Caddy log-directory write path required for validation
- Unit, configuration, and service changes retain atomic backup, validation, health checking, and rollback

## 0.5.9 - 2026-07-13

### Added

- Microsoft Entra application-role enforcement for `EdgeWatch.Admin` and `EdgeWatch.Viewer`
- Admin-only settings console for the private site overlay and write-only credential replacement
- Socket-activated privileged helper with validation, backup, health verification, and rollback
- Role display in account and active-session details
- Explicit local-stream metric and local-client drill-down
- Full-page Administration and Protection Center workspaces with responsive navigation
- Credential vault with masked stored-value metadata and local replacement-value visibility controls
- Read-only nftables preflight through the privileged administration socket

### Fixed

- Topology node text escaping node boundaries
- Inconsistent technical evidence labels and boolean values
- Linode Cloud Firewall checks reporting API status 500 on Linodes whose firewall is attached through a Linode Interface
- Manual and automatic IP blocks failing because the hardened administration helper excluded `AF_NETLINK`

### Security

- Default Access, missing roles, and unknown roles are denied
- At the original 0.5.9 release, existing secrets were not returned to the browser. R10 adds explicit, audited, administrator-only reveal with automatic re-masking.
- Administrative APIs are enforced server-side and remain unavailable to viewers

## 0.5.7 - 2026-07-13

### Added

- Live operations summary for platform status, user impact, active threat patterns, and capacity
- Dependency-aware operational checks with impact and suggested actions
- Collector-generated live dependency topology with clickable node details
- Explicit current-snapshot-only and no-new-storage contract

### Changed

- Topology status now comes from the collector rather than being reconstructed only in the browser
- Release validation now requires operations intelligence in the fresh 0.5.7 snapshot
- Upgrade preflight now runs tests and application imports as the unprivileged service account

### Storage boundary

- No new database tables, request history, raw log retention, or polling frequency

## 0.5.5 - 2026-07-13

- Added exact Plex client identifier correlation for conservative connection profiles.
- Added safe Plex user, client, playback, and playback-session identifiers to session snapshots.
- Added confirmed account context and evidence to remote connection UI.
- Added ambiguity safeguards so labels, usernames, and IP addresses alone never establish identity.
- Added Node.js to installer prerequisites for frontend behavior tests.
- Retained the 0.5.4 map route persistence, traffic reconciliation, private site overlay, and rollback fixes.

All notable EdgeWatch changes are documented here.

## 0.5.5 - 2026-07-13

### Added

- Private `/etc/edgewatch/site.toml` overlay for deployment-specific domains, addresses, aliases, topology, Caddy activity sources, and custom port labels
- Scoped public, private, and WireGuard aliases
- Configuration-driven topology service nodes
- Distribution sanitization regression test
- Installer preservation, backup, rollback, and examples for the private site configuration

### Changed

- Caddy activity classification now reads log paths, hostnames, kinds, and labels from configuration
- Public peer display names now come from configured aliases in the collector snapshot
- Topology rendering now uses `snapshot.topology.services` instead of fixed application names and addresses
- Public examples and tests now use generic names, reserved domains, and documentation networks

### Removed

- Hardcoded deployment domains, public addresses, private topology names, Caddy log sources, and retired Plex ports
- Personal attribution and personal test identity data from the distributable package

### Fixed

- Known remote services appearing as permanent source-code concepts rather than only when a matching connection is observed

## 0.5.3 - 2026-07-13

### Added

- Authenticated `/api/v1/identity` endpoint containing only safe display metadata
- Installer discovery of non-secret tenant, application, and session settings from oauth2-proxy
- Configuration migration with rollback-safe backup and preservation of existing nonblank identity labels
- Behavioral tests for offscreen routes and identity metadata isolation

### Changed

- Signed-in account details now use dynamic configuration instead of misleading generic browser text
- Account drawer can show the Microsoft Entra tenant ID, application client ID, directory label, and session timing

### Fixed

- Active route lines disappearing when their client endpoint moved outside the current map viewport
- Missing useful Entra application and tenant details in the signed-in account drawer

## 0.5.2 - 2026-07-12

### Added

- Clickable Active Streams and Streaming Activity Streams cards with a full Plex client roster
- Clickable Remote Clients and Remote Streams cards with filtered client rosters
- Remote-session representation during short socket-sampling gaps caused by buffered playback
- Flow context showing remote-through-VPS and local-home-network Plex client counts
- 30-second rolling VPS egress average for traffic comparison

### Changed

- Plex traffic comparison now includes only remote sessions and separates paused remote sessions
- Flow panel title now explicitly describes connections to the VPS
- Security evidence fields stack labels above values for reliable tablet rendering

### Fixed

- Local Plex sessions inflating the remote Plex bandwidth comparison
- Active remote Plex sessions disappearing from the client view during a momentary TCP sampling gap
- Ambiguity between all Plex streams and connections visible on the VPS
- Long security evidence labels overlapping their values

## 0.5.1 - 2026-07-12

### Changed

- Connection routes are generated from currently rendered MapLibre cluster or client markers
- Cluster routes aggregate connection count, active state, and direction
- Routes recalculate after clustered data updates and map movement
- Installer activation explicitly restarts all EdgeWatch services
- Installer health verification requires the newly installed version

### Fixed

- Dashed routes that appeared to stop short when their endpoint clients were hidden inside a cluster
- Upgrades that could leave already-running processes on the prior release after the symlink changed

## 0.5.0 - 2026-07-12

### Added

- Per-finding Acknowledge and mute switch for every active finding
- Acknowledged Findings card above Recent Security Events
- Persistent acknowledgement actor, time, severity, category, and lifecycle state
- Dedicated control database and acknowledgement event timeline
- Resume alerts behavior and automatic acknowledgement clearing on resolution
- Separate loopback-only active monitor-user service
- GitHub workflow, issue templates, contribution guide, support guide, security policy, release checklist, and proprietary license

### Changed

- Muted findings retain severity and posture score contribution
- Repeated events and ntfy messages are suppressed only for the acknowledged fingerprint
- Trusted identity is accepted only from oauth2-proxy `X-Auth-Request-*` headers
- Caddy example strips client-supplied identity headers and routes monitor-user paths to port 8766
- Web systemd unit can write only to the control directory
- Backup uses SQLite online backup for both databases
- Installer backs up and restores systemd units during failed activation rollback
- Long dashboard content wraps cleanly on desktop and mobile
- Unchanged acknowledgement reconciliation avoids unnecessary row writes

### Fixed

- Hardcoded sign-out and tenant-specific browser values
- Missing map zoom target
- Cards that could overflow with long endpoint, listener, service, event, or finding data

## 0.4.0 - 2026-07-12

- Added local MapLibre GL JS rendering with a local PMTiles basemap
- Added map asset installation and validation controls
- Improved dashboard map interaction and visual layout

## 0.3.1 - 2026-07-11

- Corrected WireGuard keepalive parsing
- Corrected TLS certificate compatibility behavior
- Improved connection classification, recent flows, topology, and local map context

## 0.3.0 - 2026-07-11

- Initial packaged EdgeWatch command-center release
# Current security boundary: 0.6.1 R9

The full distribution includes Viewer and Admin roles, authenticated acknowledgement and administrative mutations, and separate administration and read-only attribution sockets. The web process is unprivileged. Admin operations are bounded, allowlisted, role checked, and protected by the existing origin/action/body policies. The collector has no listening socket. The current full installer does not automatically rewrite OAuth, Caddy, DNS, or UFW configuration and refuses an existing deployment.

Optional Arrify and release-relay integrations are disabled without explicit configuration. Do not expose application or helper ports publicly. See INSTALL.md for the supported authenticated HTTPS boundary and RELEASE_NOTES_0.6.1_R9.md for R9 protocol, pagination, and overlay details. Older version-specific sections below describe the evolution of these controls and do not restrict current mutations to acknowledgement alone.

# EdgeWatch 0.5.9 R12 security review

## Assessment

EdgeWatch provides useful defense and operations visibility for a specific Ubuntu edge. It combines exposure, identity, firewall, availability, certificate, tunnel, host health, connection, and application signals.

It is not proof of host integrity and does not replace an IDS, EDR platform, SIEM, malware scanner, vulnerability scanner, external attack-surface scanner, or independent backup service.

## Protected assets

- VPS and service configuration
- network topology and observed remote addresses
- SSH activity
- Plex session information
- monitoring integrity and history
- Linode, Plex, ntfy, and oauth2-proxy secrets
- authenticated operator identity
- acknowledgement state

## Public boundary

- Uvicorn binds only to `127.0.0.1:8765`.
- The monitor-user helper binds only to `127.0.0.1:8766`.
- oauth2-proxy binds only to loopback.
- Caddy owns public HTTPS and authentication.
- Ports 8765, 8766, and 4180 must not be opened in UFW or the Linode Cloud Firewall.
- TrustedHostMiddleware enforces the configured host allowlist.

## Authentication header trust

The acknowledgement endpoint and active-user helper accept identity only from oauth2-proxy `X-Auth-Request-*` headers.

The supplied Caddy pattern removes client-supplied copies before `forward_auth`, then copies authenticated values from oauth2-proxy. Generic `X-Forwarded-Email`, `X-Forwarded-User`, and `Remote-User` are removed and are not accepted as application identity.

A spoofed identity header sent directly to the public hostname is therefore discarded at the proxy boundary.

## State-changing request protection

The main service exposes the finding acknowledgement mutation and a bounded set of `EdgeWatch.Admin` configuration and protection mutations. Every mutation uses a fixed route allow list.

Controls include:

- authenticated identity required
- exact HTTPS Origin host required
- `application/json` required
- custom `X-EdgeWatch-Action` header required
- 4096-byte body limit
- strict request model with unknown fields rejected
- fingerprint length and character validation
- acknowledgement allowed only for a finding present in the current live snapshot
- database work moved off the asynchronous event loop

Other non-GET and non-HEAD requests to the main service are rejected. Administration mutations additionally require the `EdgeWatch.Admin` application role and use the privileged Unix-socket helper for configuration or firewall changes.

## Identity metadata isolation

`GET /api/v1/identity` requires a trusted oauth2-proxy identity header. Its response is generated from a fixed allowlist of display fields. The installer and status API read only non-secret oauth2-proxy settings needed for administration, such as issuer, tenant ID, client ID, redirect URI, scope, allowlist, and cookie timing. Client secrets, cookie secrets, tokens, and session cookies are not included in status responses.

The configuration backup is restored automatically if installation fails after identity migration. Existing nonblank identity labels are not overwritten.

## Least privilege

### Collector

- Runs as root only because host, firewall, WireGuard, and journal evidence requires elevated access.
- Has no listener.
- Uses fixed command arrays without shell execution.
- Uses a restricted capability set and systemd sandbox.
- Writes only under the configured runtime and data directories.

### Main web service

- Runs as `edgewatch`.
- Reads snapshot, history, configuration, and static files.
- Cannot read `/etc/edgewatch/secrets.toml`.
- Can write only `/var/lib/edgewatch/control`.
- Has no shell, upload, or arbitrary file API.
- Sends only fixed administration actions to the root-owned Unix socket after server-side role and request-policy checks.

### Monitor-user helper

- Runs as `edgewatch`.
- Keeps only a memory roster.
- Returns identity, device class, browser class, and timestamps, but not client addresses.
- Is reachable only through loopback or the authenticated Caddy route.

## Browser security

- Content Security Policy allows local scripts, styles, images, workers, and connections only.
- Framing is denied.
- MIME sniffing is disabled.
- Referrer information is suppressed.
- Browser permissions such as camera, microphone, and geolocation are denied.
- Observed data is rendered with text nodes rather than HTML insertion.
- No analytics, CDN, remote font, or live third-party map request is used.

## Private site configuration

`/etc/edgewatch/site.toml` contains no credentials, but it can reveal domains, addresses, aliases, and topology. Keep it root-owned, readable only by the `edgewatch` group, and out of public repositories.

## Secrets

`/etc/edgewatch/secrets.toml` is expected to be `root:root` mode 0600. The web service account must not be able to read it.

Secrets are not copied into browser snapshots. Backups omit them unless `--include-secrets` is explicitly requested. Secret-inclusive backups are unencrypted and require external protection.

## Storage and integrity

- Live JSON is atomically replaced.
- Monitoring and control databases use SQLite rollback-journal mode and full synchronization.
- Write transactions are short and control writes use `BEGIN IMMEDIATE` for serialization.
- Monitoring history remains read-only to the web service.
- Backup uses SQLite's online backup API.
- Retention is bounded.
- Finding and notification state uses stable fingerprints.
- Concurrent acknowledgement requests are idempotent and create one event.

Rollback-journal mode was selected for the small control store to avoid relying on WAL behavior and its additional shared-memory files. This is a conservative choice for a low-write control database.

## Integration controls

- Plex calls use only configured URLs and bounded responses.
- Linode checks use GET requests and should use a read-only token.
- ntfy uses outbound publishing and supports bearer authentication.
- GeoIP lookup is local so observed addresses are not sent to a lookup API.
- Every local command and external request has an explicit timeout.

## Dependency review

- Runtime dependencies are exactly pinned in `requirements.lock`.
- `pip check`, Ruff, Bandit, compilation, and the full unit suite are required before packaging.
- Starlette is pinned at 1.3.1, the patched release for its multipart form parsing advisory. EdgeWatch does not expose a form-upload route.
- The online advisory feed could not be queried from the final isolated build because outbound DNS resolution failed. The live command is documented in TEST_REPORT.md.

## Security coverage

Strong coverage includes:

- public listeners and unexpected ports
- UFW and optional Linode Cloud Firewall state
- SSH password, root, key, and authentication settings
- recent SSH successes and failures
- public and internal TCP connection context
- WireGuard peer freshness and topology
- TLS expiry and endpoint reachability
- DNS alignment
- expected and failed systemd services
- warning-level service journal activity
- package updates, reboot need, unattended updates, AppArmor, NTP, and network sysctls
- capacity, interface errors, drops, and connection count
- Plex availability and stream behavior
- persistent findings, ntfy lifecycle, and per-finding acknowledgement

## Limitations

- No packet payload inspection
- No signature-based network detection
- No file integrity monitoring
- No rootkit or malware scan
- No operating-system vulnerability database scan
- No external Internet scanner
- No automatic IP reputation labels
- Automated firewall blocking is limited to configured high-confidence HTTP policies and administrator actions
- No general-purpose service restart or arbitrary configuration remediation
- Sample-based collection can miss very short connections
- A local process able to reach loopback could submit a cosmetic monitor-user heartbeat, although it cannot reach the public service without host access and it gains no privilege from doing so

## Recommended operating policy

- Keep all application ports loopback-only.
- Keep Caddy and oauth2-proxy authentication in front of every route.
- Restrict SSH at the cloud firewall to trusted sources where practical.
- Use read-only Linode credentials.
- Treat a private ntfy topic like a secret or use authenticated ntfy access.
- Review findings before acknowledging them.
- Keep Ubuntu, Caddy, oauth2-proxy, Python dependencies, and GeoIP data current.
- Retain provider snapshots independently of EdgeWatch backups.
- Run `systemd-analyze security` on the live VPS after installation.

## Application roles and privileged configuration

EdgeWatch 0.5.9 accepts only `EdgeWatch.Admin` and `EdgeWatch.Viewer` from the trusted oauth2-proxy role header. Default Access, missing roles, and unknown role values are denied. Administrative navigation is hidden for viewers, but the authoritative protection is server-side authorization on every administrative API.

The web process remains unprivileged and cannot read `/etc/edgewatch/secrets.toml`. Administrative changes cross a root-owned Unix socket to a narrowly scoped socket-activated helper. The helper validates allowed fields, rejects secret-like keys in the site overlay, never returns existing secret values, creates restrictive backups, writes atomically, restarts only the required EdgeWatch services, validates health, and restores the previous configuration on failure.

### Bounded administration records

The administration helper keeps at most 100 transaction records and 200 configuration backup files. These records contain status, actor identity, timestamps, and changed field names only. Secret values are never recorded. Caddy activity log paths submitted through the console must remain under `/var/log/caddy`.

## R11 consolidated administration corrections

R11 incorporates the production hotfixes into the immutable release rather than relying on direct edits to the active installation.

The administration helper retains `ProtectSystem=strict`, `NoNewPrivileges`, private devices, protected kernel controls, restricted namespaces, and its existing address-family allowlist.  `/var/log/caddy` is added as the narrow writable exception required for Caddy to initialize configured access-log file writers during candidate validation.  The installer removes the temporary equivalent drop-in after integrating that path into the primary unit and restores the prior state during rollback.

Landing-page normalization parses complete TOML assignments before replacing them.  This prevents a partial rewrite of multiline arrays from leaving syntactically valid-looking but unsafe orphaned content.  Exact-host URL-check migration changes only entries that point to the previous landing hostname and preserves unrelated destinations and metadata.

The browser no longer asks for a redundant confirmation before credential reveal.  This is a usability change rather than an authorization reduction.  Reveal still requires `EdgeWatch.Admin`, the same-origin request boundary, JSON mutation controls, the exact action header, an allow-listed field, and helper-side audit logging.  The returned value is placed in a read-only field and remasked after 30 seconds.

## R10 privileged nftables boundary

Protection decisions are evaluated from observed high-confidence web activity. Firewall mutation is not performed directly by the unprivileged web process. The request crosses `/run/edgewatch-admin.sock` to a root-owned, socket-activated helper with fixed action names, validated public IP addresses, bounded durations, and argv-only `nft` execution.

The helper's systemd sandbox permits only `AF_UNIX`, `AF_INET`, `AF_INET6`, and `AF_NETLINK`. `AF_NETLINK` is required because nftables communicates with the kernel through Netlink. R10 adds a read-only `nft list ruleset` preflight through the production socket during installation. Activation is rejected and rolled back when that path is unavailable.

The credential workspace does not return complete stored secrets to the browser. The inspection eye reveals only length and final-four metadata. Replacement values can be revealed locally while being typed, then are submitted only through the bounded administration request.

## R10 protection-history schema and fault isolation

The protection database now enforces uniqueness only for rows where `active=1`. Multiple inactive rows for the same address are retained as history. Initialization detects the legacy `UNIQUE(ip, active)` schema, copies every row into the corrected table inside an immediate SQLite transaction, replaces the table, and creates a partial unique index on active rows.

The installer creates the normal EdgeWatch backup before activation and validates that the legacy index is gone and the partial active-only index exists after activation. The corrected schema is backward-readable by the prior 0.5.9 code.

Protection evaluation is isolated from the main metrics collection path. An SQLite, filesystem, or protection runtime error produces an unavailable protection status for that sample without discarding the rest of the dashboard snapshot. The next collector cycle retries the protection path.

## R10 credential inspection

Stored credentials are masked in normal status responses. Full reveal is intentionally available only for the supported EdgeWatch-managed fields and only through a dedicated `EdgeWatch.Admin` mutation. The request requires the normal same-origin, JSON content type, and exact action-header controls. The helper returns only the selected field, records the administrator and field name in the journal, and the interface remasks the value after 30 seconds.

A revealed value can still appear in browser memory, developer tools, screenshots, or local extensions. Administrators should reveal credentials only when necessary and should treat the browser session as a privileged workstation session.

## R10 landing-page transaction

Landing-page changes touch security-sensitive reverse-proxy and authentication configuration. Controls include:

- public FQDN validation
- current and new DNS resolution with at least one matching address
- explicit confirmation that the generated Entra callback URI was registered
- temporary Caddy candidate validation using the installed Caddy binary
- temporary oauth2-proxy candidate parsing and `--config-test` validation
- root-owned backups and atomic file replacement
- Caddy reload before oauth2-proxy redirect cutover
- EdgeWatch, oauth2-proxy, and Caddy active-state checks
- local EdgeWatch health validation
- restoration of every touched file and service configuration after failure

The prior hostname is retained as a transition alias. This is a deliberate recovery control rather than an automatic removal of the old public route.

## R10 renewable authentication

The Microsoft Entra authorization request includes `offline_access`, and oauth2-proxy refresh is scheduled before the expected short-lived access token expires. Existing sessions are not silently upgraded and must reauthenticate once. If a session later expires or refresh fails, the browser stops protected API polling and presents an explicit sign-in action instead of repeatedly following authentication redirects as data requests.


## R12 passive reputation security review

The reputation subsystem is intentionally separated from enforcement for R12.

### Trust boundary

- Only public routable addresses already present in the existing current or recent public-peer collections are eligible for background enrichment.
- Manual lookup is restricted to authenticated `EdgeWatch.Admin` requests and rejects non-public addresses.
- Provider URLs are fixed in code.  User input cannot choose a destination host, scheme, port, or path outside the encoded IP component.
- Requests use HTTPS, bounded timeouts, a one-megabyte response limit, and a dedicated user agent.
- Provider credentials remain in the root-protected secrets file.
- Normal status responses expose configured state, length, and suffix metadata, not the secret value.
- Existing same-origin, action-header, body-size, and administrator-role controls protect the manual query endpoint.

### Availability controls

- Background work uses a bounded nonblocking queue.
- Provider calls run outside the collector's primary collection path.
- Provider exceptions are converted to cached error results.
- The agent continues collecting if reputation initialization or observation fails.
- Cached results and configurable worker spacing reduce provider traffic.
- Atomic local request reservations prevent concurrent workers from exceeding the configured daily safety limit.
- Old request-ledger rows are pruned because they are needed only for short daily-limit accounting.

### Enforcement boundary

The R12 reputation module does not import `ProtectionStorage`, call block operations, modify nftables, or alter policy thresholds.  Its aggregate payload explicitly reports `observe_only = true` and `enforcement_enabled = false`.

### Data handling

Reputation data is stored in a dedicated SQLite database under the existing EdgeWatch control directory.  The database contains public IPs, timestamps, provider summaries, normalized provider details, errors, and aggregate scores.  API keys are never stored in this database.

# EdgeWatch configuration reference

Runtime configuration is stored outside immutable releases:

```text
/etc/edgewatch/config.toml
/etc/edgewatch/site.toml
/etc/edgewatch/secrets.toml
```

`config.toml` contains general application settings. `site.toml` is an optional private overlay for environment-specific domains, addresses, aliases, topology, and Caddy log sources. `secrets.toml` contains credentials and remains root-only.

The loader merges dictionaries from `site.toml` over `config.toml`. Repeated tables and lists in `site.toml` replace the corresponding values from `config.toml`. If `app.site_config_path` is omitted, EdgeWatch looks for `site.toml` beside `config.toml`.

## File permissions

```text
root:edgewatch 0640 /etc/edgewatch/config.toml
root:edgewatch 0640 /etc/edgewatch/site.toml
root:root      0600 /etc/edgewatch/secrets.toml
```

Verify:

```bash
sudo stat -c '%U:%G %a %n' \
  /etc/edgewatch/config.toml \
  /etc/edgewatch/site.toml \
  /etc/edgewatch/secrets.toml
sudo -u edgewatch test ! -r /etc/edgewatch/secrets.toml && echo protected
```

## App settings

`[app]` controls sampling, retention, timezone, storage paths, and the private overlay path.

```toml
[app]
sample_interval_seconds = 5
history_interval_seconds = 15
security_interval_seconds = 30
maintenance_interval_seconds = 900
retention_days = 14
history_points_max = 2880
timezone = "UTC"
data_dir = "/var/lib/edgewatch"
runtime_dir = "/run/edgewatch"
secrets_path = "/etc/edgewatch/secrets.toml"
site_config_path = "/etc/edgewatch/site.toml"
```

## Web settings

The web service must remain loopback-only. Put the public hostname in the private site overlay.

```toml
[web]
bind_host = "127.0.0.1"
bind_port = 8765
allowed_hosts = ["monitor.example.com", "127.0.0.1", "localhost"]
```

## Identity display metadata

`[identity]` contains safe values shown in the signed-in account drawer. These are identifiers and display settings, not credentials.

```toml
[identity]
provider = "Microsoft Entra ID"
directory_name = "Example Directory"
tenant_id = "11111111-2222-3333-4444-555555555555"
application_name = "EdgeWatch"
client_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
access_label = "Assigned enterprise application user"
session_lifetime = "8 hours"
session_refresh = "Every 1 hour"
```

The installer fills blank values from oauth2-proxy when possible. Never place client secrets, cookie secrets, tokens, or cookies in this section.

## Monitoring and security

`[monitoring]` defines the public interface, transfer reference, expected systemd services, WireGuard interfaces, flow retention, and expected public DNS names.

`[security]` defines expected public listeners and warning thresholds. Listener lists are posture expectations, not firewall rules.

```toml
[security]
allowed_public_tcp_ports = [22, 80, 443]
allowed_public_udp_ports = [443, 51820]
```

## Environment-specific private overlay

Start from `deploy/site.toml.example`. Use documentation addresses and domains only in the public repository. Put real values only in `/etc/edgewatch/site.toml`.

### Custom service port labels

```toml
[service_ports]
"5055" = "Request service"
```

Built-in generic labels cover SSH, DNS, HTTP, HTTPS, WireGuard, and Plex. Old or environment-specific ports should not be added to application source.

### Connection and WireGuard aliases

```toml
[[peer_aliases]]
name = "Media Node A"
allowed_ip = "10.200.0.2/32"
scope = "private"

[[peer_aliases]]
name = "Known Remote Service"
allowed_ip = "198.51.100.54/32"
scope = "public"
```

Supported scopes are `any`, `public`, `private`, and `wireguard`. A public alias is applied only when a matching connection is actually observed. It does not create a permanent map or topology entry.

### Plex servers and URL checks

```toml
[[plex_servers]]
name = "Media Node A"
url = "https://10.200.0.2:32400"
timeout_seconds = 4
tls_verify = false

[[url_checks]]
name = "Media Node A public"
url = "https://media-a.example.com/identity"
timeout_seconds = 4
tls_verify = true
expected_status_min = 200
expected_status_max = 200
certificate_warn_days = 21
failure_retries = 3
retry_delay_seconds = 2
follow_redirects = false
response_contains = "machineIdentifier="
```

Configure a separate HTTPS `/identity` check for **every public DNS alias** of each Plex server, and list those check names in its `[[topology_services]]` entry. Require HTTP 200, valid TLS, no redirect, and a Plex identity response. An HTTP 200 login or generic proxy page is not Plex health.

`failure_retries = 3` means the initial failure plus three consecutive retry failures are required before the endpoint affects operational status. Retries are eligible after `retry_delay_seconds` and run on the next collector sample; they do not wait for the normal interval or sleep inside collection. A success resets the failure counter and restores availability immediately. During confirmation, the last confirmed result remains in effect; a new endpoint with no confirmed result is Unknown. The dashboard shows the pending attempt count.

Normal URL checks use `[app].security_interval_seconds` (30 seconds by default), capped at 300 seconds. Runtime state is local to the collector process and is rebuilt after restart. Private Plex session/API telemetry remains a separate signal from public HTTPS availability.

### Caddy activity sources

Caddy log paths, hostnames, and application labels are configuration, not source-code constants.

```toml
[[caddy_activity_sources]]
name = "Media Node A"
log_path = "/var/log/caddy/media-a-access.log"
hosts = ["media-a.example.com"]
kind = "plex"
label = "Plex request"
```

Supported `kind` values are free-form labels. The frontend recognizes `edgewatch` as an administrative dashboard connection and `plex_notification` as a service connection. A source with `kind = "plex"` receives additional Plex path classification automatically.

### Configured topology services

The topology view reads service nodes from configuration. No media node, request application, address, or hostname is hardcoded in JavaScript.

```toml
[[topology_services]]
name = "Media Node A"
eyebrow = "MEDIA BACKEND"
peer_name = "Media Node A"
check_names = ["Media Node A public", "Media Node A tunnel"]
path = "wireguard"
link_label = "Plex"
```

`path` may be `wireguard` or `edge`. Only configured topology services are rendered. Public connection aliases are never promoted into topology nodes automatically.

## Arrify playback and recent Alexa commands

The web service uses `ARRIFY_BASE_URL` and the existing server-side `ARRIFY_EDGEWATCH_TOKEN` to poll `/api/v1/integrations/edgewatch/now-playing`. Configure these through a protected service environment file as described in `INSTALL.md`. The successful feed’s positive `poll_after_seconds` controls upstream polling; failures back off and respect `Retry-After`. The browser only reads EdgeWatch’s authenticated same-origin API. EdgeWatch does not contact LAN speakers.

Playback rows are independent observations keyed by `session_id`. App, Alexa, and native Sonos sessions for the same listener, including multiple speaker rooms, coexist. `source` and `client_type` identify Alexa or Sonos sessions. Native Sonos uses the `Sonos` client label and its observed group name, such as `Bedroom + 1`; its client address identifies the observed group coordinator. Device, state, and observed position/duration are displayed without inferring playback from bandwidth or HTTP stream counts. A buffered speaker can keep playing with zero active HTTP streams. Existing bitrate, encoding, and bandwidth fields remain available when the feed supplies them; missing bandwidth remains unavailable.

Every successful upstream response replaces the current playback and command snapshots. Removed identities disappear immediately. During upstream failures, playback expires at its supplied `expires_at`; command observations expire after a bounded freshness lease (30 seconds at the default five-second poll interval, at most five minutes) and are also limited to the feed’s recent 24-hour command window. Authentication failure clears both views and protected artwork access immediately.

The separate **Recent Alexa commands** view is keyed by `activity_id` and shows selection, absolute `control_count`, last control, last event, and both timestamps. Repeated polls never add counts; a lower count or zero replaces the previous value after a counter reset. Commands do not establish listening, playback duration, or HTTP stream counts. Older feeds without `alexa_activity` continue to show playback and report command activity as unsupported. This integration adds no local command-history database.

Artwork URLs and credentials remain server-side. The dashboard receives opaque same-origin artwork identifiers; protected artwork is served only while an authorized, unexpired playback row still references it.

## GeoIP, Linode, and notifications

GeoIP database paths belong in `[geoip]`. Linode resource identifiers belong in `[linode]`, while the API token belongs only in `secrets.toml`. Notification behavior belongs in `[notifications]`; the dashboard URL may be placed in the private site overlay.

## Secrets format

Start from `deploy/secrets.toml.example`.

```toml
[plex]
token = "COMMON_PLEX_TOKEN"

[[plex_tokens]]
name = "Optional server-specific name"
token = "OPTIONAL_OVERRIDE"

[ntfy]
url = "https://ntfy.sh/LONG_RANDOM_PRIVATE_TOPIC"
token = ""

[linode]
api_token = "READ_ONLY_TOKEN"
```

## Apply changes

```bash
sudo /opt/edgewatch/current/scripts/edgewatch-ctl.sh test
sudo /opt/edgewatch/current/scripts/edgewatch-ctl.sh restart
```

## Entra roles and the administration console

EdgeWatch accepts exactly two Microsoft Entra application-role values:

- `EdgeWatch.Admin`
- `EdgeWatch.Viewer`

Default Access, missing roles, and any other role value are rejected. oauth2-proxy must map the Entra `roles` claim to `X-Auth-Request-Groups`, and Caddy must remove client-supplied identity headers before copying the trusted proxy result.

Administrators receive an Administration section under the settings gear. The console edits the private `/etc/edgewatch/site.toml` overlay and can replace or explicitly clear supported credentials. Stored credential values are masked by default. An `EdgeWatch.Admin` user may explicitly reveal one selected value after confirmation; the interface remasks it after 30 seconds. A blank replacement field leaves the current value unchanged.

Every save is validated, backed up, written atomically, followed by a controlled EdgeWatch restart and health check. Failed runtime validation restores the prior files automatically.

## R11 landing-page normalization and URL checks

When Administration changes the public landing hostname, R11 updates these private overlay values together:

- `[web].allowed_hosts`, preserving the previous host as a transition entry
- `[monitoring].expected_public_hostnames`, making the new host primary while preserving existing monitored hosts
- `[notifications].dashboard_url` when it still points to the previous landing host
- the `url` value of any `[[url_checks]]` entry whose hostname exactly matches the previous landing host

Single-line and multiline TOML assignments are supported.  Unrelated public checks, tunnel checks, ports, paths, queries, and check metadata are preserved.  Repeating normalization with the same old and new hostname produces no additional change.

## R11 stored credential interaction

Stored values remain masked until an `EdgeWatch.Admin` presses the eye control.  Reveal no longer requires a second browser confirmation because the authenticated button action is already protected and audited.  The revealed value is displayed in a read-only field, selected immediately, selected again on field click, and remasked after 30 seconds.

## R10 notification-provider administration

The Administration workspace manages every supported `[notifications]` setting:

```toml
[notifications]
enabled = true
provider = "ntfy"
minimum_severity = "high"
cooldown_seconds = 900
recovery_notifications = true
dashboard_url = "https://edgewatch.example.com"
```

The ntfy destination and optional bearer token remain in `/etc/edgewatch/secrets.toml`:

```toml
[ntfy]
url = "https://ntfy.example.com/private-topic"
token = "OPTIONAL_BEARER_TOKEN"
```

The portal validates the provider, severity, cooldown, dashboard URL, and the requirement for an ntfy destination when notifications are enabled. The Send saved-config test action uses the currently saved configuration, not unsaved fields.

## R10 public landing page

Administration discovers the active public hostname from oauth2-proxy and shows the related local control-plane state. A hostname change requires:

- a public fully qualified domain name
- DNS for the new hostname that overlaps the current hostname address set
- the generated `/oauth2/callback` URI registered in the Microsoft Entra Web application
- successful validation by the installed Caddy and oauth2-proxy binaries

A successful apply preserves the previous hostname as a transition alias, updates local Caddy and oauth2-proxy configuration, updates the EdgeWatch host allowlist and expected hostname monitoring, and updates the notification dashboard link when it referenced the old hostname.

Microsoft Entra is an external control plane. EdgeWatch does not modify the app registration. The administrator must register the displayed callback URI before confirming the change.

## R10 renewable sessions

For the Microsoft Entra v2.0 authorization-code flow, oauth2-proxy is configured with:

```toml
scope = "openid profile email offline_access"
cookie_refresh = "45m"
cookie_expire = "8h"
```

Existing sessions must sign out and sign in once after this migration so the new authorization request can receive a refresh token.


## R12 reputation providers

Reputation settings belong in the private site configuration.  The feature is disabled by default.

```toml
[reputation]
enabled = false
cache_seconds = 86400
error_cache_seconds = 900
lookup_timeout_seconds = 5
worker_interval_seconds = 1
queue_limit = 1000

[reputation.abuseipdb]
enabled = false
daily_query_limit = 900
max_age_days = 90

[reputation.greynoise]
enabled = false
daily_query_limit = 250

[reputation.spamhaus]
enabled = false
daily_query_limit = 1000
dataset = "ZEN"

[reputation.virustotal]
enabled = false
daily_query_limit = 250
```

Provider credentials belong only in `/etc/edgewatch/secrets.toml`:

```toml
[reputation]
abuseipdb_api_key = ""
greynoise_api_key = ""
spamhaus_dqs_key = ""
virustotal_api_key = ""
```

### Required fields

- AbuseIPDB requires an API key.  `max_age_days` controls the report lookback requested from the check endpoint.
- GreyNoise Community can operate without a key at the provider's anonymous limit.  A key can be added for authenticated access.
- Spamhaus requires a DQS key.  `dataset` accepts `ZEN`, `SBL`, `XBL`, `SBL-XBL`, `PBL`, or `AUTHBL`.
- VirusTotal requires an API key.

`daily_query_limit` is an EdgeWatch local safety limit, not a claim about the provider plan.  Set it at or below the allowance for the account and license in use.

### Manual testing

The Administration query tool accepts one public routable IPv4 or IPv6 address.  It uses the currently saved provider configuration and can optionally ignore the EdgeWatch cache.  Private, loopback, link-local, reserved, and malformed addresses are rejected.

### Score meaning

`edgewatch-reputation-v1` returns 0 through 100, where 100 is best.  Provider results remain visible next to the aggregate so the score can be reviewed rather than treated as an unexplained verdict.  Provider errors and local rate-limit events do not become malicious evidence.

### Evaluation boundary

R12 does not expose reputation on the main dashboard and does not use reputation for blocking.  Enabling providers only enables passive enrichment and manual testing.

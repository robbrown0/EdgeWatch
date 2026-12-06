# Install EdgeWatch 0.6.1 R9 on a new Ubuntu server

This is a **complete fresh-server distribution**, based on the running 0.6.1 R9 application. It is not the historical R7-to-R9 delta. The full installer refuses existing EdgeWatch releases, units, and data directories. Do not remove an existing deployment to bypass that check; use [UPGRADE.md](UPGRADE.md).

## Requirements

- Ubuntu 22.04 or 24.04 with systemd and administrator access.
- Python 3.10+; the installer provisions Python/venv, Node.js, curl, networking tools and nftables using Ubuntu packages. Internet access to Ubuntu and PyPI is required. When the system Node.js is older than 18 (including stock Ubuntu 22.04), a checksum-pinned official Node.js 22.23.5 is provisioned inside the release for frontend validation; that step also requires nodejs.org access. It does not replace the system Node installation.
- A dashboard hostname and Caddy reverse proxy for public HTTPS.
- oauth2-proxy with Microsoft Entra application roles for authenticated access.
- Optional: WireGuard, Plex, Arrify, GeoIP/MMDB, local PMTiles, Linode, ntfy, reputation-provider accounts, or a private release-monitor relay.

No production configuration, credentials, databases, or large map archive is included. The installer does not change Caddy, OAuth, UFW, cloud firewall, or DNS configuration. Do not open application ports 8765, 8766, or 4180 to the Internet.

## 1. Obtain and verify the full package

From [GitHub v0.6.1-r9](https://github.com/robbrown0/EdgeWatch/releases/tag/v0.6.1-r9), save `edgewatch-0.6.1-r9-install.tar.gz` and `edgewatch-0.6.1-r9-install.tar.gz.sha256` together on the server.

```bash
sha256sum -c edgewatch-0.6.1-r9-install.tar.gz.sha256
tar -xzf edgewatch-0.6.1-r9-install.tar.gz
cd edgewatch-0.6.1-r9
sha256sum --quiet -c MANIFEST.sha256
```

Stop if either checksum check fails. Review `deploy/config.toml`, `deploy/site.toml.example`, and `deploy/secrets.toml.example`.

## 2. Preflight and install

```bash
sudo bash scripts/install.sh --preflight-only
sudo bash scripts/install.sh
```

Preflight checks platform, build identity, package integrity (when installing a release archive), systemd, and absence of an existing deployment. Installation creates the service account, immutable application directory and isolated virtual environment; runs the extracted suite and static checks; installs protected templates, all services and sockets; and verifies the exact build, fresh successful connection intelligence, role enforcement and helper access. Failed activation removes only the attempted new installation. Pre-existing private config files are retained.

The installer attempts optional conntrack and geoipupdate installation. To opt out, add `--no-install-optional-dependencies`. Without conntrack, routed/forwarded visibility is reduced. Zero forwarded flows is also valid when no routed traffic exists.

For managed hosts with all required system packages already provisioned, `--skip-system-packages` skips APT only; dependency, test and activation checks still run.

The dashboard is initially loopback-only. Local health succeeds before public authentication is configured. That is not yet a completed public deployment.

## 3. Configure the host

```bash
sudo nano /etc/edgewatch/config.toml
sudo nano /etc/edgewatch/site.toml
sudo nano /etc/edgewatch/secrets.toml
```

The neutral primary interface is replaced by the default-route interface when available. Verify it. Configure monitored services, public endpoint checks, allowed listener ports, and any WireGuard interfaces; no WireGuard interface is assumed by the full-install template.

Set `[web].allowed_hosts` to `127.0.0.1`, `localhost`, and your dashboard hostname. Keep `bind_host = "127.0.0.1"`. Add environment hostnames and topology to `site.toml`, keeping it out of Git. Set credentials only in the separate secrets file. The web service must not read that file:

```bash
sudo chown root:edgewatch /etc/edgewatch/config.toml /etc/edgewatch/site.toml
sudo chmod 0640 /etc/edgewatch/config.toml /etc/edgewatch/site.toml
sudo chown root:root /etc/edgewatch/secrets.toml
sudo chmod 0600 /etc/edgewatch/secrets.toml
sudo -u edgewatch test ! -r /etc/edgewatch/secrets.toml
sudo /opt/edgewatch/current/scripts/edgewatch-ctl.sh test
```

Review Protection Center policy and Disabled/Shadow/Enforce behavior before enabling automated enforcement. Configure allowlists and management-access safeguards for your own host. Reputation lookup integrations remain optional and disabled by default.

## 4. Configure authenticated HTTPS

Use `deploy/oauth2-proxy.cfg.example` as a template for a separately installed oauth2-proxy. Replace the tenant/client identifiers and callback URL; generate and protect client/cookie secrets. Assign Entra roles `EdgeWatch.Admin` or `EdgeWatch.Viewer`. Missing roles, Default Access and unknown roles are denied. Required proxy settings include:

```text
http_address = "127.0.0.1:4180"
set_xauthrequest = true
oidc_groups_claim = "roles"
```

Merge `deploy/Caddyfile.example` into your existing Caddy configuration, replacing `monitor.example.com`. Do not duplicate a hostname block. The pattern removes client-supplied identity headers, forwards authentication, copies trusted role headers, and sends roster requests to 8766 and dashboard requests to 8765.

```bash
sudo caddy validate --config /etc/caddy/Caddyfile
sudo systemctl reload caddy
sudo systemctl restart edgewatch-agent edgewatch-web edgewatch-monitor-users
```

If Caddy or oauth2-proxy is not installed, complete their official installation and identity-provider configuration before these commands. EdgeWatch does not create or own an Entra application.

## 5. Optional assets and integrations

The PMTiles archive is intentionally separate. Supply a licensed basemap at `/opt/edgewatch/current/edgewatch/static/maps/edgewatch.pmtiles` with root ownership and group-readable access for `edgewatch`; consult `MAP_ASSET_REFERENCE.txt` and `THIRD_PARTY_NOTICES.md`. Install GeoLite2 City/ASN databases using your MaxMind account and `scripts/configure-geoip.sh`. Core host monitoring works without map/GeoIP assets.

Arrify is disabled unless both `ARRIFY_BASE_URL` (HTTPS) and `ARRIFY_EDGEWATCH_TOKEN` are configured for the web service. Use a protected systemd environment file; never commit the token. Optional release monitoring is disabled unless `EDGEWATCH_RELEASE_RELAY_HOST` is configured; the private relay must implement `/api/status`. Optional `EDGEWATCH_RELEASE_RELAY_PORT` defaults to 8795, and `EDGEWATCH_RELEASE_SOURCE_ADDRESS` can select a tunnel source address. The relay is for a trusted private network and does not carry an embedded deployment address. Restart the web service after changing environment configuration.

## 6. Accept the installation

```bash
systemctl is-active edgewatch-agent edgewatch-web edgewatch-monitor-users edgewatch-admin.socket edgewatch-attribution.socket
curl -fsS http://127.0.0.1:8765/healthz
curl -fsS http://127.0.0.1:8766/healthz
sudo env PYTHONPATH=/opt/edgewatch/current /opt/edgewatch/current/venv/bin/python /opt/edgewatch/current/scripts/verify-install.py
sudo -u edgewatch env PYTHONPATH=/opt/edgewatch/current /opt/edgewatch/current/venv/bin/python /opt/edgewatch/current/scripts/check-admin-socket.py
```

Expect `version: 0.6.1`, `revision: R9`, `build: 0.6.1 R9`, `asset_cache_key: 0.6.1-r9`, fresh telemetry, and active sockets. Open your public HTTPS URL: an unauthenticated visitor must be challenged; a Viewer must not access administrator mutations; an Admin must be able to view Administration. Verify live updates, optional integrations, finding acknowledgement/resume and configured notifications. A public authentication round trip requires your own Entra/Caddy deployment and is not supplied by the release archive.

Create your first backup with `sudo /opt/edgewatch/current/scripts/backup.sh`. Standard backups omit secrets. Protect any separate secrets backup.

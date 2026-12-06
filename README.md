# EdgeWatch Command Center 0.6.1 R9

EdgeWatch is a self-hosted Ubuntu command center for network connections, host health, service availability, security posture, and media activity. The public full-install distribution reconciles the deployed **0.6.1 R9** application with GitHub, including the current operations layout and deployed connection, inventory, transfer-accounting, and optional Arrify integrations.

[Product website](https://www.edgewatch.cc) · [GitHub releases](https://github.com/robbrown0/EdgeWatch/releases/latest) · [Installation](INSTALL.md) · [Security model](SECURITY.md)

## Current capabilities

- Live CPU, memory, disk, traffic, service, endpoint, TLS, DNS, WireGuard, and Plex monitoring.
- Connection lifecycle history, process and service attribution where observable, optional conntrack evidence, device aliases, and separate client/infrastructure location evidence.
- Local MapLibre/PMTiles map assets with stable routes and retained camera state; the large PMTiles archive and GeoIP databases are installed separately.
- Viewer-safe connection details, Microsoft Entra `EdgeWatch.Admin` and `EdgeWatch.Viewer` role enforcement, Administration, Protection Center, passive reputation enrichment, and configurable protection modes.
- Persistent finding acknowledgements, ntfy notification routing, SQLite history, and protected administration and attribution sockets.
- Optional Arrify playback integration; optional release-monitor relay, both disabled when unconfigured. No deployment-specific upstream is embedded.

## New-server installation

Supported: **Ubuntu 22.04 / 24.04**, Python 3.10+, systemd, administrator access, and outbound package-repository access. Configure Caddy, oauth2-proxy, and Microsoft Entra before exposing the dashboard publicly.

On the server, save both assets from [the GitHub release](https://github.com/robbrown0/EdgeWatch/releases/tag/v0.6.1-r9):

- `edgewatch-0.6.1-r9-install.tar.gz`
- `edgewatch-0.6.1-r9-install.tar.gz.sha256`

```bash
sha256sum -c edgewatch-0.6.1-r9-install.tar.gz.sha256
tar -xzf edgewatch-0.6.1-r9-install.tar.gz
cd edgewatch-0.6.1-r9
sudo bash scripts/install.sh --preflight-only
sudo bash scripts/install.sh
```

The full installer contains the complete application. It does **not** require R7 or an earlier compact upgrade archive. It refuses existing deployments, managed units, or data directories. Follow [INSTALL.md](INSTALL.md) for the required authentication and hostname configuration, optional maps, and final acceptance checks.

Existing installations must use a separately qualified upgrade path; see [UPGRADE.md](UPGRADE.md). This website/release reconciliation does not upgrade a running server.

## Security boundaries and limits

The dashboard and user roster listen on loopback. Caddy strips supplied identity headers and oauth2-proxy provides trusted Entra roles. The web service is unprivileged; bounded administration actions and read-only attribution use separate socket-activated helpers. Keep ports 8765, 8766, and 4180 private.

Environment-specific hostnames, addresses, and topology belong in `/etc/edgewatch/site.toml`. Credentials belong in protected secrets or explicitly documented integration configuration. Neither is part of this distribution.

EdgeWatch is not an IDS, EDR, SIEM, vulnerability scanner, or proof that a host is uncompromised. Sampling can miss short connections. Remote-device processes and traffic that does not traverse this host cannot be observed without additional telemetry. Reputation evidence alone does not justify a block.

## Documentation and development

See [release notes](RELEASE_NOTES.md), [configuration](CONFIGURATION.md), [architecture](ARCHITECTURE.md), [operations](OPERATIONS.md), [contributing](CONTRIBUTING.md), and [third-party notices](THIRD_PARTY_NOTICES.md). Revision-specific documents are historical context; the root installation and release guides describe this full distribution.

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.lock
PYTHONPATH=. .venv/bin/python -m unittest discover -s tests -q
```

EdgeWatch is proprietary source-available software. The [license](LICENSE) permits installation and operation for personal and internal organizational use; it is not an open-source license.

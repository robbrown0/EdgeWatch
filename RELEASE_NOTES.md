# EdgeWatch 0.6.1 R9 — complete server distribution

This release reconciles GitHub with the running **0.6.1 R9** command center. Earlier GitHub releases stopped at 0.5.5; the former product website offered a 0.5.9 R11 delta. Neither represented the deployed application.

## Current application

- Connection Intelligence: stable flow identity and lifecycle, process/service evidence, optional conntrack attribution, device aliases, and conservative confirmed/unknown identity handling.
- Viewer-safe connection cards and details, stable local-map routes, operations and service health, media/streaming activity, endpoint/TLS checks, and transfer accounting.
- Entra Viewer/Admin roles, Administration and Protection Center, acknowledgement controls, passive reputation evidence, and configurable protection modes.
- R9 stabilization: bounded keyset pagination (25 default, 50 maximum), shared 2 MiB admin-response handling, additive merging only for monitored services and expected hostnames, and architecture health based on explicit/fresh evidence.
- Deployed dashboard and inventory refinements and optional Arrify/release-monitor integration. Private upstream addresses and personal display-name overrides were removed from the public distribution; optional integrations are disabled until configured.

## New full installer

The package contains complete application source and runtime/browser assets. A new Ubuntu 22.04 or 24.04 server does not need R7 or any compact upgrade package. The installer provisions dependencies, installs admin and attribution sockets, validates exact build/collector/role health, and cleans up a failed initial activation. It does not overwrite an existing deployment or modify an existing identity-provider/proxy configuration.

Install using [INSTALL.md](INSTALL.md), including checksum verification and the required authenticated HTTPS setup. The large PMTiles archive and GeoIP databases remain separately supplied optional assets.

## Scope and compatibility

Application identity remains `0.6.1 R9` / `0.6.1-r9`, matching the deployed build. This is a complete distribution of the reconciled deployed source, not a claim that the old compact R9 artifact was a clean installer. Existing-server upgrades require separate qualification; see [UPGRADE.md](UPGRADE.md). Public Entra sign-in and integration acceptance remain deployment-specific.

See [TEST_REPORT.md](TEST_REPORT.md) for validation evidence and [LICENSE](LICENSE) for source-available usage terms.

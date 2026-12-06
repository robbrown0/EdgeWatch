# Known Limitations, EdgeWatch 0.6.0 R1

- This build environment cannot validate the target VPS firewall, Caddy routing, Plex traffic, or real provider credentials.
- Automatic delayed reputation enrichment records the required decision and duration-audit structures, but the first production deployment should validate refresh-worker timing before relying on delayed extension operationally.
- Browser acceptance uses fixture data rather than the live node database.
- ResourceWarning messages from legacy web-control tests remain non-fatal and predate this release.
- No AI, behavioral telemetry, cross-node trust sharing, or automatic permanent blocking is included.

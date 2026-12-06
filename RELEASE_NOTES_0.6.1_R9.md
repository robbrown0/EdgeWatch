# EdgeWatch 0.6.1 R9 Release Notes

## Purpose

R9 is a focused stabilization release for the finalized R7 production line. It corrects dependency reporting, Connection Intelligence response handling, configuration overlay behavior, and Architecture topology accuracy without adding new enforcement, AI, or telemetry categories.

## Corrections

### Conntrack capability

The installer now detects the userspace `conntrack` command, identifies its package or source when possible, and attempts to install the supported distribution package by default. Failure to install this optional capability does not abort EdgeWatch. The installer reports reduced forwarded-flow visibility clearly.

A `forwarded_flows_observed` value of zero remains valid when no routed or forwarded flows exist.

### Connection Intelligence pagination

The administration query endpoint now defaults to 25 rows and allows at most 50 rows per page. Results use an opaque, validated keyset cursor. The cursor freezes the maximum database row identifier for the sequence, so newly inserted rows do not create duplicates or omissions while older pages are being read.

### Admin socket hardening

The web application now uses the shared admin client implementation. Request and response ceilings are separate, the defensive response ceiling is 2 MiB, and oversized responses are drained before the client closes the socket. The helper returns a controlled error for oversized responses and handles disconnected clients without a traceback or failed transient systemd unit. Deferred post-actions are not executed when confirmation cannot be delivered.

### Configuration overlays

Only these list fields use ordered, unique additive merge semantics:

- `monitoring.services`
- `monitoring.expected_public_hostnames`

All other overlay values retain replacement semantics. Existing `site.toml` files are migrated atomically while preserving comments, unrelated sections, ownership, and mode.

### Architecture accuracy

Collector state is derived from snapshot freshness. A fresh snapshot is healthy, a stale snapshot is degraded with its age, and missing evidence is unknown. Missing service rows no longer mean unavailable. Caddy and optional oauth2-proxy nodes follow explicit service evidence, and the public dashboard path reflects the installed deployment shape.

## Compatibility

- Version: `0.6.1`
- Revision: `R9`
- Build: `0.6.1 R9`
- Asset cache key: `0.6.1-r9`
- Supported baseline: exact finalized `0.6.1 R7`, including the narrowly recognized live R7 hotfix variants documented by the installer
- Data migrations: additive only
- Existing configuration, secrets, connection history, aliases, policies, reputation data, and protection data are preserved

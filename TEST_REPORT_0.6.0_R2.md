# EdgeWatch 0.6.0 R2 Test Report

## Corrective release purpose

R2 supersedes R1. The live R1 installation reached healthy 0.6.0 services, but the collector snapshot still reported version 0.5.9. The installer correctly rejected the mismatched snapshot and restored the active 0.5.9 R14 release.

R2 centralizes runtime version and revision identity and adds regression coverage for every validation surface used during activation.

## Automated results

- Package, patcher, clone, manifest, archive, and installer contract tests: 18 passed.
- Application regression tests: 281 passed.
- Total unique Python unit and contract tests: 299 passed.
- New release identity tests: 2 passed.
- Intelligent Blocking and UI tests: 22 passed within the application suite.
- Browser acceptance: passed for Admin and Viewer roles at desktop and mobile widths.
- Python compilation: passed.
- JavaScript syntax: passed.
- Shell syntax: passed.
- Systemd unit validation: passed.
- Package and payload manifest validation: passed.
- Private deployment literal scan: passed.
- Credential boundary and unsafe shell execution scans: passed.
- Reputation theme token and enforcement isolation scans: passed.

The inherited SQLite ResourceWarning messages in a small number of web-control tests remain non-fatal and do not represent failed assertions.

## Runtime identity regression coverage

The R2 identity tests verify that:

- `VERSION` is 0.6.0.
- `REVISION` is R2.
- `edgewatch.__version__` and `edgewatch.__revision__` match the package files.
- `pyproject.toml` matches the runtime version.
- Health, collector snapshots, Operations output, Administration validation, browser cache keys, and product User-Agent strings consume the centralized identity.
- The collector no longer contains a stale hard-coded 0.5.9 snapshot version.

## R14 activation simulation

The simulator used a complete EdgeWatch 0.5.9 R14 fixture and the real installer transaction path.

Result: passed.

Measured installer subprocess time: 32.7 seconds.

The simulation verified:

- Exact active baseline requirement of 0.5.9 R14.
- Protected configuration and SQLite database archive creation.
- Reputation and protection database migration.
- Intelligent Blocking default mode of Shadow.
- Atomic 0.6.0 R2 activation.
- Matching 0.6.0 R2 health and fresh snapshot identity.
- Protection history schema preservation.
- Exact EdgeWatch.Admin and EdgeWatch.Viewer boundaries.
- Default Access and unassigned-user rejection.
- Viewer rejection from Administration APIs.
- Privileged Administration socket validation.

## Forced rollback simulation

A failure was injected after database migration.

Result: passed.

Measured installer subprocess time: 25.2 seconds.

The simulation verified restoration of:

- The R14 current-release symlink.
- Configuration and secrets.
- Protection, reputation, control, and primary databases.
- Protection history and allow exceptions.
- OAuth configuration and role behavior.
- Privileged Administration units.
- The original R14 release contents.

The incomplete R2 release directory was removed.

## Browser coverage

Browser acceptance passed for:

- Gear-only Administration entry.
- Full Administration workspace navigation.
- Intelligent Blocking controls.
- Reputation Live Activity split panes.
- Admin and Viewer authorization behavior.
- Desktop layout.
- Mobile layout.
- Full-page open, close, and navigation behavior.

## Performance probe

A 10,000-decision development-host probe measured:

- Mean decision evaluation: 0.016286 ms.
- Mean SQLite decision persistence: 0.031169 ms.
- The mode-filtered Recent Decisions query used covering index `idx_intelligent_decisions_mode`.
- No temporary sort appeared in the query plan.

These measurements are development-host probes, not production VPS latency guarantees.

## Production validation boundary

The build environment cannot directly validate the target VPS nftables rules, live Caddy routing, Plex traffic, provider credentials, production systemd behavior, or production database concurrency. The installer keeps Shadow as the default and performs live health, snapshot, role, Administration, schema, and socket checks before committing activation.

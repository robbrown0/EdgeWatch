# EdgeWatch 0.6.0 R1 Test Report

## Results

- Package and installer contract tests: 17 passed.
- Application regression tests: 279 passed.
- New Intelligent Blocking and UI tests included in the regression suite: 22 passed.
- Browser acceptance: passed for Admin and Viewer roles at desktop and mobile widths.
- R14 activation simulation: passed in 41.9 seconds.
- Forced migration failure and rollback simulation: passed in 35.5 seconds.
- Python compilation, JavaScript syntax, shell syntax, and systemd unit validation: passed.
- Manifest validation and archive safety checks: passed.
- Private deployment literal scan: passed.
- Credential and unsafe shell-construction source scans: passed after excluding documented placeholder examples.

## Performance probes

A 10,000-decision in-memory evaluation and SQLite persistence probe measured:

- Mean decision evaluation: 0.017112 ms.
- Mean decision persistence: 0.040453 ms.
- Recent decisions mode query used `idx_intelligent_decisions_mode` with no temporary sort.

These measurements are development-host probes, not production VPS latency guarantees.

## Installer and rollback

The simulator used a complete EdgeWatch 0.5.9 R14 payload fixture. It verified protected backups of configuration and both databases, preserved role and provider configuration, activated 0.6.0 R1 with Shadow mode, and restored R14 after a forced post-migration failure. The patcher uses atomic file replacement so hard-linked R14 baseline files cannot be modified before activation.

## Browser coverage

Validated gear-only Administration entry, Protection workspace navigation, Viewer restrictions, responsive mobile layout, Live Activity controls, and full-page workspace open and close behavior.

## Known validation boundary

Actual nftables, systemd, Caddy, Plex traffic, provider credentials, and production database behavior must be confirmed on the target VPS after installation. No live firewall changes were made from the build environment.

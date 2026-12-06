# EdgeWatch 0.6.0 R4 Test Report

## Automated results

- Package and installer contract tests: 19 passed.
- Application regression tests: 282 passed.
- Total unique Python tests: 301 passed.
- Browser acceptance: passed for Admin and Viewer at desktop and mobile widths.
- JavaScript syntax: passed.
- Python compilation: passed.
- Shell syntax: passed.
- Systemd unit validation: passed.
- Package and payload manifests: passed.
- Private deployment literal and secret scans: passed.

## Installer simulations

- R14 to R4 activation: passed.
- Forced R4 failure restored R14: passed.
- R2 to R4 activation: passed in 30 seconds.
- Forced R4 failure restored R2: passed in 25 seconds.

The R2 simulations verify the exact revision-upgrade path required after the R3 baseline-guard defect. Both activation paths validated 0.6.0 R4 health and snapshot identity, database schemas, role boundaries, administrator configuration, and the privileged administration socket.

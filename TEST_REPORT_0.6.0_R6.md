# EdgeWatch 0.6.0 R6 Test Report

## Automated results

- Package, patcher, archive, manifest, and installer contract tests: 17 passed.
- Complete application regression tests: 285 passed.
- Total unique Python tests: 302 passed.
- Python compilation: passed.
- JavaScript syntax: passed.
- Shell syntax: passed.
- systemd unit validation: passed.
- Browser acceptance: passed for desktop Admin, tablet Admin, desktop Viewer, and mobile Admin and Viewer experiences.
- Reputation enforcement-isolation scan: passed.
- Private deployment literal and secret scan: passed.

## Installer simulations

- R14 to R6 activation with new Shadow default: passed in 33 seconds.
- Forced R14 rollback: passed in 25 seconds.
- R2 Shadow policy activation and preservation: passed in 34 seconds.
- Forced R2 rollback with Shadow policy preservation: passed in 25 seconds.
- R2 Enforce policy activation and preservation: passed in 34 seconds.
- R2 Disabled policy with emergency kill switch enabled: passed in 33 seconds.
- Forced R2 rollback with Enforce and emergency kill switch enabled: passed in 27 seconds.

The policy-preservation simulations verify that revision upgrades do not silently reset the administrator-selected mode or emergency kill-switch state. R14 first migration still defaults to Shadow with the kill switch off.

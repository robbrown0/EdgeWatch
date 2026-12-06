# EdgeWatch 0.6.1 R9 Test Report

## Completed in the artifact build environment

A total of 24 automated unit and contract tests passed:

- 9 package, identity, manifest, security-scan, installer-contract, and syntax tests
- 8 configuration overlay, topology, and conntrack capability tests
- 7 Connection Intelligence pagination and admin protocol tests

Two additional deterministic installer scenarios passed:

1. Synthetic exact R7 activation to R9 followed by an idempotent second install
2. Forced failure after configuration migration with restoration of the R7 symlink, site overlay, and failed target cleanup

Additional checks passed:

- supplied R7 archive SHA256 verification
- exact package manifest verification, 83 entries
- exact payload manifest verification, 51 entries
- Python source compilation, 31 source files at the pre-manifest syntax pass
- JavaScript syntax validation with Node.js
- shell syntax validation

## Existing R7 regression suite

The R9 installer runs the complete installed-tree test discovery during staged validation and real upgrade. The compact R7 package supplied for this build does not include the inherited full installed tree, so the inherited R7 tests that require `config.py`, `operations.py`, `index.html`, the virtual environment, and other baseline-only files could not be executed directly in the artifact sandbox.

## Not represented as completed

- real bare-host clean installation
- real systemd socket activation
- real Caddy and oauth2-proxy routing
- real browser rendering and console checks
- production `/healthz` and `systemctl --failed` after R9 activation

These remain host UAT items. The package does not claim they passed in the build sandbox.

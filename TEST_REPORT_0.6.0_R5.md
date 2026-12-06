# EdgeWatch 0.6.0 R5 Test Report

## Scope

R5 validates the corrective upgrade paths from both the original 0.5.9 R14 baseline and an already active 0.6.0 R2 node.  It adds regression coverage for bounded Live Activity responses, stale helper failure cleanup, live build identity, current Intelligent Blocking wording, and the 1024 pixel tablet split-pane layout.

## Automated results

- Application regression suite: 285 tests passed.
- Package, patcher, clone, manifest, archive, installer-contract, and simulation-contract suite: 18 tests passed.
- Total unique Python tests: 303 passed.
- JavaScript syntax validation: passed.
- Python compilation: passed.
- Shell syntax validation: passed.
- systemd unit validation: passed.
- Distribution privacy and secret scans: passed.
- Unsafe shell construction scans: passed.

## Browser acceptance

Playwright acceptance passed for:

- Administrator desktop layout.
- Administrator 1024 by 1366 tablet layout.
- Administrator mobile layout.
- Viewer mobile layout and authorization boundaries.
- Dynamic Administration build identity from `/healthz`.
- Current Intelligent Blocking mode wording.
- Live Activity control and results pane separation.
- Reachable filters with independently scrolling results.
- No filter-to-result overlap at tablet width.

## Upgrade and rollback simulations

The actual installer path was exercised against isolated production-shaped fixtures.

| Baseline | Scenario | Result | Elapsed |
| --- | --- | --- | --- |
| 0.6.0 R2 | Successful activation to R5 | Passed | 34 seconds |
| 0.6.0 R2 | Forced post-migration failure and rollback | Passed | 24 seconds |
| 0.5.9 R14 | Successful activation to R5 | Passed | 36 seconds |
| 0.5.9 R14 | Forced post-migration failure and rollback | Passed | 28 seconds |

The simulations verified active symlink restoration, configuration restoration, database restoration, role preservation, admin unit restoration, matching `0.6.0 R5` health and snapshot identities, Shadow mode preservation, and cleanup of partial target releases.

## Live Activity response regression

The polling path is bounded at 50 groups in the browser, authenticated API, privileged helper, and storage layer.  Grouped polling results omit the complete observation and `details_json`; selected-IP detail APIs retain sanitized evidence.  An oversized-payload fixture verifies that the helper response remains below its 196,608 byte transport ceiling.

## Helper failure cleanup

The installer clears only failed transient `edgewatch-admin@...service` instances.  Cleanup occurs after health, snapshot identity, role boundaries, authenticated Administration APIs, and the current admin socket self-test have passed.  A current helper failure therefore cannot be hidden by the cleanup step.

## Result

EdgeWatch 0.6.0 R5 passed the complete corrective release validation and is the supported baseline for subsequent development.

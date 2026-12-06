# EdgeWatch 0.6.1 R1 test report

## Result

EdgeWatch 0.6.1 R1 passed the finalized application, package, browser, security, performance, upgrade, rollback, manifest, and archive-validation test gates completed in the build environment.

## Baseline proof

- Uploaded baseline archive: `edgewatch-0.6.0-upgrade-r6.tar(1).gz`
- Verified SHA-256: `f573fa386b24ed38510be293d996c8eb2845d70da8634138e7a7a21c5b4a0b0a`
- The checksum matched the uploaded checksum file.
- The extracted source contained the live R6 build-card hotfix markers `0.6.0-r6` and `EdgeWatch 0.6.0 R6`.
- The untouched R6 application suite passed 285 tests.
- The immutable local baseline commit was `33f9366`.

## Final automated results

| Test area | Result |
| --- | --- |
| Full application and R6 regression suite | 310 passed |
| Nested subtests reported by the application suite | 8 passed |
| Package, patcher, manifest, installer, archive, and security contracts | 22 passed |
| Viewer performance test | 1 passed in 0.156 seconds |
| Security scan subset | 5 passed |
| Python compilation | Passed |
| JavaScript syntax | Passed, 10 files |
| Shell syntax | Passed, 9 files |
| Payload manifest verification | Passed |
| Package manifest verification | Passed |

The application suite preserves coverage for Intelligent Blocking, deterministic blocking, reputation-assisted decisions, Shadow, Enforce, Disabled, kill switch, active blocks, allow exceptions, provider configuration, reputation activity, roles, authentication, Plex, Caddy, SSH visibility, health, migrations, installer behavior, and rollback contracts.

## Viewer and API coverage

The new tests cover:

- Display-state priority and centralized status tokens
- Green known state, blue administration state, amber Review state, orange suspicious state, red malicious and blocked states, and faded recently-ended state
- Independent direction line patterns
- Shared card, marker, route, badge, detail, activity, and legend state metadata
- Separate activity, service relationship, trust, protection, and direction fields
- Viewer-safe connection, reputation, decision, provider, and protection serialization
- Null and unavailable reputation behavior
- Provider health summaries without credentials or quota details
- Long IPv6 handling
- Edge Protection summary calculations
- Bounded and grouped Recent Protection Activity
- Shared map and card selection state that survives refresh
- Viewer and Administrator read authorization
- Viewer denial from existing action APIs
- Bounded parameters, cursor handling, ID validation, SQL injection rejection, and IDOR rejection
- Build metadata and cache-key generation
- Health, build card, and static assets agreeing on `0.6.1 R1`
- No active R5 or R6 label in R1 runtime assets

## Browser and responsive acceptance

Chromium browser automation passed the full-page Admin and Viewer experiences at:

- Desktop width
- Narrow mobile width
- iPad portrait dimensions, 1024 by 1366
- iPad landscape dimensions, 1366 by 1024

The browser suite verified the EdgeWatch Connections title and subtitle, viewer-friendly active connection terminology, map and card status-color consistency, marker selection, card selection, selected-route persistence during refresh, direction legend semantics, Viewer-safe details, no Viewer action controls, Edge Protection, Recent Protection Activity, long-address wrapping, responsive panel geometry, visible role separation, and R1 build identity.

A visual review of the generated screenshots caught and corrected a tablet grid-span defect. The final browser geometry assertions verify that Edge Protection and Recent Protection Activity render side by side in landscape and stack without horizontal overflow in portrait.

## Cached R6 asset upgrade

A same-browser-context test loaded the actual patched R6 build-card JavaScript, then the actual R1 JavaScript. It closed and reopened the tab, refreshed the R1 content, and verified:

- The build card changed from `EdgeWatch 0.6.0 R6` to `EdgeWatch 0.6.1 R1`.
- The asset cache key changed from `0.6.0-r6` to `0.6.1-r1`.
- R1 remained visible after tab close, reopen, and refresh.

The installer separately validates that rendered HTML references the R1 cache identifier. No manual browser cache clearing is required by the release design.

## Performance

The consolidated Viewer summary test used:

- 50 active clients
- 500 recent protection events
- 10,000 historical Intelligent Blocking decisions
- Mixed inbound, outbound, and mixed directions
- Cached local reputation rows

It returned 50 bounded connection summaries and 12 bounded recent activity items. The test completed in 0.156 seconds and confirmed use of the indexed Intelligent Blocking source-IP query path. Dashboard requests performed no provider API calls.

## Upgrade simulation

A full simulated activation from the exact sanitized patched R6 fixture passed. The simulation verified:

- R6 hotfix baseline acceptance
- Atomic R1 activation
- R1 health and build metadata
- R1 static cache identifier
- Viewer rendering and Viewer summary availability
- Database integrity
- Exact Intelligent Blocking policy preservation
- Secrets and provider credential preservation
- Active block and allow-exception preservation
- Role and service configuration preservation

## Forced rollback simulation

All requested injected failure checkpoints passed:

| Failure checkpoint | Result |
| --- | --- |
| After database migration | Patched R6 fully restored |
| After static asset installation | Patched R6 fully restored |
| After service restart | Patched R6 fully restored |
| After health validation | Patched R6 fully restored |

Each rollback verified logical database equality, exact secrets preservation, exact Intelligent Blocking values, removal of the partial R1 release, restoration of the R6 build-card hotfix, and restoration of service configuration. The simulations did not manipulate a live firewall, and the installer contains no new firewall mutation path.

## Security and privacy validation

The security tests passed for:

- Viewer read-only API boundaries
- Administrator action guards
- No Viewer path to block, allow, provider refresh, policy, kill-switch, or credential functions
- No raw `details_json` in Viewer contracts
- No raw request headers, cookies, query strings, provider bodies, or credentials in Viewer responses
- No network client or provider call in the Viewer repository
- Parameter validation and bounded page sizes
- SQL injection and direct-object-reference rejection
- No known private-key or live-token signatures in active sources
- No stale R5 or R6 labels in active R1 runtime or frontend files

## Environment limitation

A Playwright WebKit browser binary and physical Safari device were unavailable in the build environment. Therefore, a native Safari execution was not claimed. Chromium passed at iPad portrait and landscape dimensions, and the independent same-session cached R6-to-R1 browser test passed with the actual release assets. Physical Safari remains a post-install acceptance check on the target iPad.

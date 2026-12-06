# EdgeWatch 0.5.9 R14 Test Report

EdgeWatch 0.5.9 R14 was built only from the supplied EdgeWatch 0.5.9 R13 release.  The supplied direct R13 archive and the archive contained in the supplied bundle were byte identical, and the supplied bundle checksum validated.

## Automated test results

- Package, patcher, clone, manifest, archive, and installer contract suite: 17 tests passed.
- Complete patched application suite and regression suite: 257 tests passed.
- Total Python unittest cases: 274 passed, 0 failed, 0 errors, 0 skipped.
- Python compilation: passed.
- JavaScript syntax validation: passed for the base application and R14 enhancement assets.
- Shell syntax validation: passed for the installer, test runner, and packaged shell scripts.
- systemd unit verification: passed.
- Browser acceptance: passed for full-page administrator and viewer experiences at desktop and mobile widths.
- Installer activation simulation: passed.
- Forced failure after R14 database migration and rollback simulation: passed.
- Distribution sanitization test: passed.
- Private deployment literal scan: passed.
- Packaged private configuration scan: passed.
- Reputation theme-token scan: passed.
- Reputation enforcement-isolation scan: passed.

## R14 reputation validation

The automated suites cover:

- AbuseIPDB normalization, including score, reports, distinct reporters, country, Tor, hosting context, and nullable evidence.
- GreyNoise normalization, including malicious, informational, RIOT, not-found, error, and not-applicable outcomes.
- GreyNoise IPv6 handling with no HTTP transport call, no provider query ledger row, no lookup ledger row, and no quota consumption.
- Aggregate score and inverse reputation risk calculation.
- Provider disagreement and non-clean treatment of errors, not-found results, and not-applicable results.
- Local R12 and R13 database migration and backfill with no provider transport access.
- Preservation of observation timestamps, counts, provenance, outbound dependency safety, and legacy unknown context.
- Caddy HTTPS attribution from request and site context without borrowing a socket port from another connection.
- Secret redaction and the absence of credentials in browser responses.
- Administrator authorization, viewer denial, CSRF protection, IP validation, filter validation, bounded page sizes, and cursor pagination.
- Grouped activity, incremental polling, pause and resume, filters, expandable IP details, provider health, diagnostics, responsive layout, and observe-only messaging.
- Indexed live activity query planning and bounded retention behavior.

## Installer simulation

The activation simulation upgraded a realistic R13 fixture, preserved configuration, secrets, protected databases, and the prior release, validated the migrated reputation database, activated R14 atomically, and confirmed the R14 health and revision response.

The forced failure after R14 database migration simulation injected a failure after migration began.  The installer restored the R13 release, active symlink, configuration, secrets, and databases.  It did not leave an R14 database active with R13 code.

The simulation host does not contain the production `edgewatch` account, so the installer simulations used `nobody:nogroup`.  The packaged installer retains `edgewatch:edgewatch` as its production default.  A test-only `maxminddb` import shim was used because the sandbox does not contain that optional installed dependency.  The shim is not included in the release package.

## Test environment notes

A small number of existing test paths emitted Python `ResourceWarning` messages for SQLite connections during interpreter cleanup.  They did not produce test failures, database integrity failures, or installer failures.  All 274 unittest cases completed successfully.

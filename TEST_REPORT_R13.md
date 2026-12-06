# EdgeWatch 0.5.9 R13 Test Report

## Baseline and scope

R13 was built exclusively from the supplied EdgeWatch 0.5.9 R12 archive. The supplied R12 archive matched its companion SHA-256 checksum before extraction.

Validation covered provider capabilities, IPv4 and IPv6 eligibility, quota and cache behavior, provenance persistence, conservative direction classification, future-enforcement eligibility, normalized evidence, scoring language, retention, diagnostics, Administration theme integration, privacy controls, complete R11 and R12 regression behavior, installation, activation, forced post-migration failure, and automatic rollback.

## Exact automated results

- Complete patched application suite: `228 tests`, all passed.
- Upgrade-package, patcher, clone, archive-safety, installer-contract, simulation-identity, and manifest suite: `17 tests`, all passed.
- Installer activation simulation: passed from active R12 to active R13 in `38.0` seconds.
- Forced failure after R13 database migration: passed in `31.3` seconds. Automatic rollback restored the R12 symlink, OAuth configuration, Administration units, and every pre-upgrade SQLite database. Test-only mutations were removed from the snapshot, control, protection, and reputation databases.
- Browser acceptance: passed using Chromium and Playwright for full desktop Administration, narrow mobile Administration, and Viewer experiences.
- Python compilation: passed for source, scripts, tests, package tooling, and generated release code.
- Python resource-warning scan: passed with zero unclosed SQLite connection warnings.
- JavaScript parsing: passed for the base application and R13 Administration assets.
- Shell syntax: passed for the package installer, test runner, and every payload shell script.
- Systemd unit validation: passed.
- Package and payload SHA-256 manifests: passed.
- Private deployment literal, private configuration, and secret scans: passed.
- R13 reputation theme section: passed with existing EdgeWatch design tokens and no literal color values.
- Reputation enforcement-isolation scan: passed with no import or invocation path to protection blocking.

## Provider capability and quota results

- GreyNoise IPv4 request construction and response normalization passed.
- GreyNoise IPv6 returned `not_applicable` and generated no external call, provider-query row, error count, error-cache retry, or repeated provider traffic.
- AbuseIPDB IPv4 and IPv6 request handling passed against deterministic provider fixtures.
- Disabled and unconfigured providers were not called.
- Cached results consumed no quota.
- Forced refresh consumed quota only for supported, enabled, configured providers.
- Daily rate-limit state was determined before external request execution and race-safe reservation remained enforced.
- Query history represented actual external-call reservations only.

## Provenance and eligibility results

- Inbound, outbound, manual, protection-event, legacy R12, and unknown observations persisted normalized context.
- Local address, local port, remote port, protocol, service, process, hostname, request classification, response status, and protection correlation persisted where available.
- Query strings, authorization values, cookies, API keys, tokens, passwords, bodies, and secret-bearing URL values were removed before persistence.
- Listener-scan failure produced unknown direction instead of guessed inbound or outbound classification.
- Inbound service clients and local protection evidence could be marked potentially eligible for future use.
- Outbound dependencies, manual-only lookups, internal addresses, loopback addresses, unknown direction, and legacy R12 context remained enforcement-ineligible.
- No reputation path created, changed, extended, shortened, or removed a protection block.

## Scoring and language results

- `reputation_score` consistently used `100` as best and `0` as worst.
- `reputation_risk` consistently used `100` as worst and equaled `100 - reputation_score`.
- One malicious provider plus unknown or informational evidence produced single-provider high-risk language, not corroborated language.
- Two malicious providers produced strong corroboration language.
- Malicious plus suspicious evidence produced strong concern only at the configured combined threshold.
- Provider errors and not-applicable results did not reduce the score.
- Hosting, cloud, CDN, data-center, VPN, Tor, or known-service classification did not become malicious evidence by itself.

## Installer and rollback results

The simulation used an active R12 release, R12-style reputation schema, existing OAuth configuration, legacy Administration units, and seeded snapshot, control, protection, and reputation databases.

Before migration the R13 installer created a root-only mode `0600` archive containing configuration, site configuration, secrets, the snapshot database, every control database, and recovery metadata. The simulation opened the archived R12 reputation database and confirmed it remained readable and unmigrated.

Successful activation preserved the seeded R12 reputation row, migrated it to `legacy_r12`, unknown direction, `unknown_context`, and enforcement-ineligible, and activated revision R13.

Forced post-migration failure restored revision R12, removed the R13 release directory, restored all seeded databases to their original schemas and values, restored OAuth and Administration unit files, and left the protected recovery archive intact.

## Limitations of build-environment validation

No live provider credential, provider allowance, production VPS, production firewall, production Caddy traffic, or production EdgeWatch database was used. Provider requests and responses were validated with deterministic fixtures, so a final administrator acceptance test with configured provider accounts remains required.

Browser acceptance was headless. It verified responsive layout, state classes, wrapping, focus visibility, masked credentials, context display, and role behavior, but it does not replace visual review on the administrator's normal browser and display.

Systemd, curl, oauth2-proxy, service activation, health responses, and rollback were exercised through the isolated installer harness. The harness validates installer decisions and filesystem effects without changing a production host.

The final archive SHA-256 is published in the companion `edgewatch-0.5.9-upgrade-r13.tar.gz.sha256` file because embedding an archive hash inside the archive would change the archive itself.

# EdgeWatch 0.5.9 release notes

## R12 passive IP reputation evaluation release

### Added

- Passive reputation enrichment for public IPs observed in existing current and recent connection snapshots
- Dedicated reputation SQLite storage with provider evidence, aggregate scores, observation metadata, and bounded local request accounting
- AbuseIPDB API v2 provider integration
- GreyNoise Community API v3 provider integration, including anonymous access support
- Spamhaus Web Query Service integration with configurable ZEN, SBL, XBL, SBL-XBL, PBL, and AUTHBL datasets
- VirusTotal API v3 IP-address integration
- Administration panel for provider enablement, credentials, rate-safety limits, caching, timeouts, queue controls, AbuseIPDB report age, and Spamhaus dataset
- Manual public-IP query tool using saved provider configuration
- Explainable `edgewatch-reputation-v1` score, where 100 is best
- Provider result caching and error caching
- Nonblocking background queue and collector fault isolation

### Safety boundary

- Reputation is disabled by default.
- Reputation is not displayed on the main dashboard.
- Reputation is not connected to automatic blocking or manual block creation.
- The reputation module has no dependency on `ProtectionStorage`.
- Provider errors, timeouts, and local rate-limit events remain visible without interrupting primary collection.
- Hosting and data-center classification alone does not create a malicious verdict.

### Changed

- Revision-specific static assets, build labels, health metadata, and tests now report R12.
- Administration can manage four additional protected provider credentials.
- The agent records public-IP observations even when background queries are disabled, allowing later controlled evaluation.

### Storage

- New database: `data_dir/control/reputation.db`
- Existing EdgeWatch databases are unchanged.
- Provider request rows older than the short daily-limit accounting window are pruned during reservations.

## R11 consolidated administration reliability release

R11 consolidated the production Administration and landing-page corrections, including Caddy log-path access, multiline TOML normalization, public URL-check migration, and popup-free stored credential inspection.

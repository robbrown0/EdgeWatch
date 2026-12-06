# EdgeWatch 0.5.9 R12 to R13 Upgrade Notes

R13 supports an in-place upgrade from an active EdgeWatch 0.5.9 R12 installation only.

The installer verifies the package manifest, runs the active R12 backup, clones R12, applies R13 atomically, runs the complete test suite, compiles Python and JavaScript, validates readability and application creation as the service account, and stops the agent before database backup and migration.

Before changing `reputation.db`, the installer creates a separate root-owned mode `0600` archive named like:

```text
/var/backups/edgewatch/edgewatch-0.5.9-r12-pre-r13-YYYYMMDDTHHMMSSZ.tar.gz
```

That archive contains:

- General configuration
- Private site configuration
- Secrets and provider credentials
- The primary EdgeWatch snapshot database when present
- Every SQLite database under the EdgeWatch control directory, including `edgewatch-control.db`, `protection.db`, and `reputation.db`
- Metadata recording the original paths, active R12 release, target revision, and archive security warning

The archive is intentionally unencrypted so it can be restored using standard host tools. It contains secrets and must remain root-only or be moved to equivalently protected encrypted storage.

The installer then migrates `reputation.db`, validates the R13 schema and observe-only boundary, installs Administration assets, activates R13, restarts only required services, and verifies the R13 health response. A forced failure at any point stops active EdgeWatch writers and restores the R12 symlink, every pre-upgrade SQLite database, OAuth configuration, Administration units, and required services.

Existing configuration, provider enablement, limits, credentials, cache settings, roles, protection history, reputation history, ownership, and permissions are preserved.

Existing R12 reputation records have no durable provenance. R13 represents them conservatively as `legacy_r12`, unknown direction, `unknown_context`, and enforcement-ineligible. Direction is never inferred retroactively.

Detailed reputation observations default to 30 days of retention. Aggregate first-seen, last-seen, and observation counts remain after detailed rows expire.

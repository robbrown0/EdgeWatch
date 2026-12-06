# EdgeWatch 0.6.1 R1 rollback guide

The installer rolls back automatically when any activation, migration, service, health, Viewer, authorization, manifest, or policy-preservation gate fails.

Automatic rollback stops R1 services, restores the `current` symlink to the patched R6 release, restores every backed-up SQLite database, restores changed oauth2-proxy and helper unit files, restarts R6, and removes the partial R1 release.

The protected backup archive is stored under `/var/backups/edgewatch` with mode `0600` and root ownership. It contains configuration, site configuration, `secrets.toml`, all EdgeWatch SQLite databases, and backup metadata.

For a manual rollback, preserve the failed state first, restore the exact patched R6 link and matching backup contents, then restart services and validate health.

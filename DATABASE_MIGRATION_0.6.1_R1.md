# EdgeWatch 0.6.1 R1 database migration notes

EdgeWatch continues to use `/var/lib/edgewatch/control/protection.db` and `/var/lib/edgewatch/control/reputation.db`. No `behavior.db`, behavioral baseline, or behavioral telemetry table is created.

R1 primarily adds read-only indexed summary access. Existing R6 migrations remain idempotent. Before migration, the agent is stopped and every EdgeWatch SQLite database matching `*.db` or `control/*.db` is copied with the SQLite backup API. Configuration, site configuration, and `secrets.toml` are included in the root-only archive.

The installer records the exact Intelligent Blocking tuple before and after migration and fails if any value changes. Active blocks, history, allow exceptions, decisions, provider evidence, credentials, policies, and role assignments are preserved.

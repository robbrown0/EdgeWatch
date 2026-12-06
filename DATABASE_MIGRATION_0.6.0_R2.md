# Database Migration Notes

The upgrade preserves protection.db and reputation.db as separate databases.

Additive protection.db structures:

- intelligent_config
- intelligent_decisions
- decision_evidence
- block_duration_adjustments

The migration uses `CREATE TABLE IF NOT EXISTS`, additive indexes, and an `INSERT OR IGNORE` Shadow configuration row.  Existing policies, observed events, blocks, exceptions, and audit history remain intact.  The installer backs up all EdgeWatch SQLite databases before migration and restores them during forced rollback.

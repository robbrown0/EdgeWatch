# Rollback EdgeWatch 0.6.1 R7

The installer automatically attempts rollback after any failed activation or validation. It restores the exact prior R5 `current` target, restores affected unit files, reloads systemd when needed, stops the failed attribution socket, restarts R5 services, and validates exact R5 health before reporting success.

For a manual rollback to the immediate preserved R5 release:

```bash
sudo ./rollback.sh
```

The script refuses to select an unverified or non-R5 target. It does not delete R7, production databases, configuration, secrets, offline maps, or private overlays.

Database schema version 1 is backward-tolerant because R5 does not consume `connections.db`. The rollback script restores the protected pre-upgrade database backup when the current installation created or modified it.

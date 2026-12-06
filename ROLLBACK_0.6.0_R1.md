# Rollback Guide

The installer retains the active R14 release and creates a root-only pre-upgrade archive of configuration and all EdgeWatch SQLite databases.  On failure it restores the previous symlink, databases, systemd units, OAuth configuration changes, and services.

Manual rollback uses the previous release path recorded in the protected backup metadata, restores the archived databases while services are stopped, atomically repoints `/opt/edgewatch/current`, reloads systemd, and restarts EdgeWatch services.

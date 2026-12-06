# EdgeWatch 0.5.9 R13 Rollback

## Automatic rollback

The installer automatically stops active EdgeWatch writers and restores the R12 release symlink, every pre-upgrade SQLite database, Administration units, OAuth configuration, and required services if migration, activation, or validation fails. The protected pre-R13 archive remains in `/var/backups/edgewatch` for administrator recovery.

## Inspect preserved recovery material

These commands do not change the host:

```bash
readlink -f /opt/edgewatch/current
find /opt/edgewatch/releases -maxdepth 1 -mindepth 1 -type d -name '0.5.9-*' -printf '%T@ %p\n' | sort -n
find /var/backups/edgewatch -maxdepth 1 -type f -name 'edgewatch-0.5.9-r12-pre-r13-*.tar.gz' -printf '%T@ %p\n' | sort -n
```

Inspect the newest safety archive before using it:

```bash
BACKUP=$(find /var/backups/edgewatch -maxdepth 1 -type f -name 'edgewatch-0.5.9-r12-pre-r13-*.tar.gz' -printf '%T@ %p\n' | sort -n | tail -1 | cut -d' ' -f2-)
printf 'Selected backup: %s\n' "$BACKUP"
sudo tar -tzf "$BACKUP"
```

## Manual rollback after a successful R13 activation

Perform this only in a maintenance window. First select the preserved R12 release and inspect both values:

```bash
R12=$(find /opt/edgewatch/releases -maxdepth 1 -mindepth 1 -type d -name '0.5.9-*' -exec sh -c 'test "$(cat "$1/REVISION" 2>/dev/null)" = R12 && printf "%s\n" "$1"' sh {} \; | sort | tail -1)
BACKUP=$(find /var/backups/edgewatch -maxdepth 1 -type f -name 'edgewatch-0.5.9-r12-pre-r13-*.tar.gz' -printf '%T@ %p\n' | sort -n | tail -1 | cut -d' ' -f2-)
printf 'R12 release: %s\nBackup: %s\n' "$R12" "$BACKUP"
```

Create a protected restore workspace and extract the archive:

```bash
RESTORE_DIR=$(sudo mktemp -d /root/edgewatch-r12-restore.XXXXXX)
sudo chmod 0700 "$RESTORE_DIR"
sudo tar -xzf "$BACKUP" -C "$RESTORE_DIR"
sudo cat "$RESTORE_DIR/BACKUP_METADATA.txt"
```

Stop EdgeWatch writers before replacing databases:

```bash
sudo systemctl stop edgewatch-agent edgewatch-web edgewatch-monitor-users
```

Restore configuration and databases from the verified archive. The default paths are shown here. Use the paths recorded in `BACKUP_METADATA.txt` when the installation uses custom locations.

```bash
sudo install -o root -g edgewatch -m 0640 "$RESTORE_DIR/configuration/config.toml" /etc/edgewatch/config.toml
sudo install -o root -g edgewatch -m 0640 "$RESTORE_DIR/configuration/site.toml" /etc/edgewatch/site.toml
sudo install -o root -g edgewatch -m 0640 "$RESTORE_DIR/configuration/secrets.toml" /etc/edgewatch/secrets.toml
sudo install -d -o edgewatch -g edgewatch -m 0770 /var/lib/edgewatch/control
sudo find "$RESTORE_DIR/data" -maxdepth 1 -type f -name '*.db' -exec install -o edgewatch -g edgewatch -m 0660 {} /var/lib/edgewatch/ \;
sudo find "$RESTORE_DIR/data/control" -maxdepth 1 -type f -name '*.db' -exec install -o edgewatch -g edgewatch -m 0660 {} /var/lib/edgewatch/control/ \;
```

Switch the release symlink atomically, restart services, and verify R12:

```bash
TMP_LINK=/opt/edgewatch/.current-r12-rollback
sudo rm -f "$TMP_LINK"
sudo ln -s "$R12" "$TMP_LINK"
sudo mv -Tf "$TMP_LINK" /opt/edgewatch/current
sudo systemctl daemon-reload
sudo systemctl restart edgewatch-admin.socket edgewatch-agent edgewatch-web edgewatch-monitor-users
curl -fsS http://127.0.0.1:8765/healthz; printf '\n'
cat /opt/edgewatch/current/REVISION
```

Expected: the health endpoint and `REVISION` report R12. Remove the temporary restore directory only after validation:

```bash
sudo rm -rf "$RESTORE_DIR"
```

Do not point R12 at an R13-migrated reputation database. Restore the pre-R13 database copy first.

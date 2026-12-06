# EdgeWatch 0.5.9 R14 Rollback

The installer automatically restores the active R13 symlink, configuration, service units, OAuth configuration, and every backed-up SQLite database if activation or health validation fails.

A successful installation preserves the R13 release directory for manual rollback.

```bash
sudo systemctl stop edgewatch-agent edgewatch-web edgewatch-monitor-users
sudo ln -sfn /opt/edgewatch/releases/<R13-release-directory> /opt/edgewatch/current
sudo systemctl daemon-reload
sudo systemctl start edgewatch-agent edgewatch-web edgewatch-monitor-users
curl -fsS http://127.0.0.1:8765/healthz && echo
cat /opt/edgewatch/current/REVISION
```

If database restoration is required, use the protected root-only archive created by the installer in `/var/backups/edgewatch`. Stop EdgeWatch services before restoring databases and preserve ownership and modes.

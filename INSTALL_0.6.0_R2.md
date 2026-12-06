# EdgeWatch 0.6.0 R2 Installation

R2 upgrades only an active EdgeWatch 0.5.9 R14 installation. Do not retry R1.

```bash
cd ~/edgewatch-0.6.0-upgrade-r2
sudo ./install.sh
```

The installer verifies both manifests, backs up configuration and every EdgeWatch SQLite database, creates an immutable release, runs the complete test suite, migrates protection.db, validates Shadow mode, activates atomically, verifies matching 0.6.0 R2 health and snapshot identities, and rolls back on failure.

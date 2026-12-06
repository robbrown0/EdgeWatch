# Installation

From the directory containing the extracted package:

```bash
cd ~/edgewatch-0.6.0-upgrade-r1
sudo ./install.sh
```

The active baseline must be EdgeWatch 0.5.9 R14.  The installer verifies manifests, backs up configuration and databases, creates an immutable release, runs tests, migrates protection.db, validates Shadow mode, activates atomically, and rolls back on failure.

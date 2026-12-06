# EdgeWatch 0.5.9 R14 Installation

## Supported baseline

Install this package only when `/opt/edgewatch/current/REVISION` contains `R13` and the current health endpoint is healthy.

## Recommended preparation

```bash
sudo /opt/edgewatch/current/scripts/backup.sh
curl -fsS http://127.0.0.1:8765/healthz && echo
cat /opt/edgewatch/current/VERSION
cat /opt/edgewatch/current/REVISION
```

## Install

Copy both R14 artifact files to the VPS, verify the published checksum, extract the archive, and run the installer as root.

```bash
cd /path/to/upload
sha256sum -c edgewatch-0.5.9-upgrade-r14.tar.gz.sha256
tar -xzf edgewatch-0.5.9-upgrade-r14.tar.gz
cd edgewatch-0.5.9-upgrade-r14
sudo ./install.sh
```

The installer creates a root-only pre-upgrade archive, copies the active R13 release, applies R14 atomically, migrates and validates the reputation database, runs tests, restarts services, validates health, and rolls back automatically on failure.

Do not paste installation wrappers containing `exit 1` into an interactive SSH shell. Run the installer command directly so an installation failure does not close the SSH session.

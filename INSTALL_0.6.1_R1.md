# EdgeWatch 0.6.1 R1 installation guide

## Supported source

The only supported active source is finalized EdgeWatch 0.6.0 R6 with the applied R6 build-card hotfix. The installer verifies the active `VERSION`, `REVISION`, R6 static cache reference, and R6 build-card source marker before it changes the installation.

## Verify and extract

```bash
sha256sum -c edgewatch-0.6.1-upgrade-r1.tar.gz.sha256
tar -xzf edgewatch-0.6.1-upgrade-r1.tar.gz
cd edgewatch-0.6.1-upgrade-r1
sha256sum -c MANIFEST.sha256
```

## Install

```bash
sudo ./install.sh
```

The installer creates a protected root-only pre-upgrade archive, copies every EdgeWatch SQLite database through the SQLite backup API, preserves configuration and secrets, validates the exact Intelligent Blocking policy tuple, installs R1 to a new release directory, updates the `current` symlink atomically, restarts required services, validates health and Viewer rendering, and rolls back on failure.

## Post-install health

```bash
curl -fsS http://127.0.0.1:8765/healthz | python3 -m json.tool
sudo systemctl is-active edgewatch-agent edgewatch-web edgewatch-monitor-users edgewatch-admin.socket
```

Expected health identity includes `version=0.6.1`, `revision=R1`, `build=0.6.1 R1`, and `asset_cache_key=0.6.1-r1`.

## Verify rendered R1 assets

Run this locally on the EdgeWatch node. Forwarded identity headers are suitable only for the loopback validation path used by the installer.

```bash
curl -fsS   -H 'X-Auth-Request-Email: verify@example.invalid'   -H 'X-Auth-Request-Groups: EdgeWatch.Viewer'   http://127.0.0.1:8765/ |   grep -E 'EdgeWatch 0\.6\.1 R1|[?&]v=0\.6\.1-r1'
```

## Confirm no stale active labels

No output is expected:

```bash
sudo grep -RInE   'EdgeWatch 0\.6\.0 R[56]|0\.6\.0 R[56]'   /opt/edgewatch/current/edgewatch/static   /opt/edgewatch/current/edgewatch/*.py
```

Historical release documentation may contain previous version labels.

## Confirm Intelligent Blocking values

```bash
sudo python3 - <<'PY_VERIFY_POLICY'
import sqlite3
path = "/var/lib/edgewatch/control/protection.db"
columns = (
    "mode", "reputation_kill_switch", "max_reputation_contribution",
    "max_auto_block_seconds", "max_evidence_age_seconds",
    "require_corroboration", "allow_delayed_extension",
    "allow_30_day_blocks", "policy_version",
)
with sqlite3.connect(path) as connection:
    row = connection.execute(
        "SELECT " + ",".join(columns) + " FROM intelligent_config WHERE id=1"
    ).fetchone()
print(dict(zip(columns, row, strict=True)))
PY_VERIFY_POLICY
```

For the established R6 configuration described for this upgrade, the values remain `enforce`, `0`, `30`, `2592000`, `86400`, `1`, `1`, `1`, and `edgewatch-intelligent-blocking-v1`.

# Install EdgeWatch 0.6.1 R7

R7 installs only over exact finalized EdgeWatch 0.6.1 R5. R2, R3, R4, R6, R7 reapplication, and every unsupported baseline are refused.

The V2 candidate is withdrawn. Confirm the active release is R5 before using V3:

```bash
sudo readlink -f /opt/edgewatch/current
```

## Verify and stage

From the extracted V3 package directory:

```bash
./verify.sh
sudo ./install.sh --preflight-only
sudo ./install.sh --staged-validation-only
```

Preflight validates the exact 1,336-entry installed R5 manifest. Staged validation temporarily clones R5, applies all 48 R7-controlled payload files, runs source and package tests with the installed virtual environment, and removes the clone. It does not migrate databases, install units, restart services, or change `current`.

The inherited virtual environment and offline maps are verified by the exact R5 manifest. The post-patch private-literal scan examines only R7-controlled changed files so harmless third-party examples cannot create false positives.

## Install

After both non-activating gates pass:

```bash
sudo ./install.sh
```

The installer creates a protected backup, clones R5, applies the delta, initializes the additive connection database, installs the attribution units, switches `current` atomically, restarts affected services, validates exact R7 web identity, validates protected API boundaries, validates the helper, and waits for a fresh successful `edgewatch.connection.v1` collector snapshot written after the R7 agent restart.

A stale snapshot cannot satisfy the V3 installer. If the new connection-intelligence collector does not complete a lifecycle cycle, installation fails and automatic rollback begins.

## Post-install checks

```bash
sudo readlink -f /opt/edgewatch/current
sudo systemctl --failed --no-pager
sudo systemctl --no-pager --full status \
  edgewatch-agent.service \
  edgewatch-web.service \
  edgewatch-attribution.socket
sudo journalctl \
  -u edgewatch-agent.service \
  -u edgewatch-web.service \
  -u edgewatch-attribution.socket \
  --since "15 minutes ago" \
  --no-pager
```

Repeated DNS parser tracebacks, repeated `Connection intelligence collection failed`, a systemd stop timeout, or a missing fresh connection-intelligence result are release-blocking findings.

Protected local HTTP APIs must continue to return 401 or 403 without the normal authentication path.

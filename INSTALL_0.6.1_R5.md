# Install EdgeWatch 0.6.1 R5

## Supported baseline

The only supported active baseline is finalized EdgeWatch 0.6.1 R2. The installer rejects R1, R3, R5, other versions, modified required R2 files, and reapplication.

Do not rerun the withdrawn R3 package.

## Verify and extract

Keep the archive and checksum in the same directory.

```bash
sha256sum -c edgewatch-0.6.1-upgrade-r5.tar.gz.sha256

tar -xzf edgewatch-0.6.1-upgrade-r5.tar.gz

cd edgewatch-0.6.1-upgrade-r5

./verify.sh
```

## Confirm R2 before installation

The release tree is protected, so use `sudo` for direct file checks.

```bash
sudo readlink -f /opt/edgewatch/current

sudo sh -c '
printf "Version: "
cat /opt/edgewatch/current/VERSION
printf "Revision: "
cat /opt/edgewatch/current/REVISION
'

curl -fsS http://127.0.0.1:8765/healthz
```

The health response must identify build `0.6.1 R2` and cache key `0.6.1-r2`.

## Install

Run the installer directly. Do not source it.

```bash
sudo ./install.sh
```

The installer performs these operations:

1. verifies the package and payload manifests
2. verifies the exact finalized R2 identity and required file checksums
3. creates a protected backup of every affected R2 file
4. clones R2 into a new immutable R5 release directory
5. applies only the compact R5 payload with atomic file replacement
6. validates identity, ownership contracts, syntax, and focused regression tests
7. switches `/opt/edgewatch/current` atomically
8. restarts only `edgewatch-web.service`
9. waits up to 90 seconds for exact R5 health identity
10. validates rendered cache identity, Viewer API access, Admin access, Viewer access, and rejection of an unassigned role
11. restores and validates R2 automatically if a post-switch check fails

The immediate R2 release is retained.

## Verify R5

```bash
sudo readlink -f /opt/edgewatch/current

sudo sh -c '
printf "Version: "
cat /opt/edgewatch/current/VERSION
printf "Revision: "
cat /opt/edgewatch/current/REVISION
'

curl -fsS http://127.0.0.1:8765/healthz
```

Expected identity:

```text
version: 0.6.1
revision: R5
build: 0.6.1 R5
asset_cache_key: 0.6.1-r5
```

## UAT

After technical verification, complete `UAT_CHECKLIST_0.6.1_R5.md` in the normal authenticated dashboard. Human UAT is the final acceptance gate for map appearance, refresh behavior, Streaming Activity placement, and connection-card usability.

## Optional cleanup

Cleanup is separate and dry-run by default.

```bash
sudo ./cleanup-old-releases.sh
```

Only after reviewing the displayed paths:

```bash
sudo ./cleanup-old-releases.sh --apply
```

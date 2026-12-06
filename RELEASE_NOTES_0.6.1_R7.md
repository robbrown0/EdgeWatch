# EdgeWatch 0.6.1 R7 Release Notes

## Status

R7 is a UAT candidate. It is not production-ready. Human UAT, exact V3 installation and rollback, real routed-device testing, real proxy testing, and real container-runtime testing remain open.

## Baseline provenance

The source baseline is the verified R2 development archive plus the verified finalized R5 compact delta. Production installation qualification uses the exact 1,336-entry installed R5 manifest with SHA-256 `88b75c68b2a08973304842bc4b42c258a4c30cb51ca7a9f8ca015b38110f05f5`.

The installer accepts only finalized R5. It supports the canonical R5 `edgewatch/web.py` hash and the byte-exact documented SSE indentation hotfix hash. Every other installed R5 manifest entry must verify exactly. Unknown R5 modifications are refused.

## Connection intelligence

R7 adds:

- Stable flow identities and open, update, and close lifecycle tracking.
- Explicit `local_process`, `forwarded_client`, `reverse_proxy_client`, `container_or_namespace`, `observed_network_flow`, and `origin_unknown` classifications.
- Process, PID, UID, username, executable basename, cgroup, systemd unit, socket inode, file descriptor, network namespace, and container metadata where safely available.
- Conntrack original and translated tuples for forwarded traffic.
- Device aliases and identity evidence.
- TTL-aware configured endpoint DNS evidence.
- Deterministic provider, service-family, and likely-activity classification.
- A versioned normalized Viewer DTO with legacy fallback.
- Separate client location and remote infrastructure location.
- Safe Viewer details and bounded Admin diagnostics.

R5 map ownership, fixed route styling, Streaming Activity placement, role enforcement, reputation, and protection behavior are preserved.

## Database and privilege changes

R7 adds `/var/lib/edgewatch/control/connections.db`. Existing EdgeWatch databases are not repurposed. Initialization is additive and idempotent.

R7 adds a socket-activated, read-only attribution helper. The main agent receives no additional capabilities. The helper accepts only bounded socket selectors and returns only allowlisted ownership metadata.

## V3 production corrections

A real Ubuntu 24.04 systemd activation of the V2 candidate exposed two defects that the deterministic pre-release suite had not found:

1. Python 3.12 rejected `decode("idna", errors="replace")`, causing optional DNS enrichment to abort every connection-intelligence cycle.
2. Installation validated web identity but did not require a fresh successful connection-intelligence snapshot before declaring success.

V3 corrects both issues:

- DNS wire labels are decoded as strict ASCII, with strict IDNA decoding only for A-labels.
- Malformed labels become bounded `DnsEvidenceError` results.
- Per-host DNS failures are isolated and retried no more than once per 60 seconds.
- DNS enrichment failure no longer prevents socket, conntrack, or lifecycle collection.
- The installer now requires a fresh post-restart `edgewatch.connection.v1` snapshot with successful lifecycle collection.
- Uvicorn graceful shutdown is bounded to five seconds so persistent SSE clients do not force the systemd 15-second stop timeout.

The withdrawn V2 candidate must not be used. V3 must be installed only after the host is confirmed back on exact R5.

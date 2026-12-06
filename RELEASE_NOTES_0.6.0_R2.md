# EdgeWatch 0.6.0 R2 Release Notes

EdgeWatch 0.6.0 R2 supersedes R1 and contains the complete Intelligent Blocking Foundation.

## R2 corrective changes

- Centralizes `__version__` and `__revision__` as the runtime source of truth.
- Corrects collector snapshot identity from 0.5.9 to 0.6.0.
- Corrects Operations payload identity to 0.6.0.
- Corrects Administration post-change health validation to expect the active release version.
- Updates package metadata, browser cache keys, footer identity, outbound User-Agent strings, installer revision, protected-backup naming, and simulation expectations.
- Adds a release-identity regression test so health, snapshots, Operations, metadata, and installer validation cannot drift independently.
- Corrects inherited installer log text that referred to R13 while upgrading from R14.

R1 reached a healthy running state on the production node, but its installer correctly rolled back because the snapshot still reported 0.5.9. No R1 retry should be attempted.

## Safety defaults

- Reputation influence defaults to **Shadow** after an R14 upgrade.
- Existing deterministic protection remains active.
- Reputation cannot independently create a block.
- External providers are never called synchronously in the request or firewall enforcement path.
- Automatic reputation-assisted blocks are temporary and use approved duration buckets.
- No AI, behavioral telemetry, quarantine, identity-provider integration, or cross-node trust sharing is included.

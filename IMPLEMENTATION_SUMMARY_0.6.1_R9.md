# EdgeWatch 0.6.1 R9 Implementation Summary

R9 is an in-place stabilization upgrade from the verified production R7 package.

## Implemented

- Optional conntrack detection, package discovery, default installation attempt, reduced-capability warning, and preflight/post-install diagnostics
- One shared bounded admin socket client used by the web application
- Separate 196,608 byte request and 2 MiB response ceilings
- Oversized-response draining and controlled helper response errors
- Broken pipe and connection reset handling with deferred post-action suppression
- 25-row default and 50-row maximum Connection Intelligence pages
- Opaque keyset cursor pagination with a frozen SQLite row ceiling and filter fingerprint
- Field-specific ordered unique overlay merges for monitored services and expected public hostnames
- Atomic, comment-preserving site overlay migration and rollback restoration
- Snapshot-freshness collector health and missing-evidence `unknown` semantics
- Accurate Caddy and optional oauth2-proxy topology paths
- R9 identity, documentation, package verification, synthetic activation, idempotency, and rollback tests

## Not changed

- No new enforcement policy
- No AI behavior
- No new telemetry category
- No database replacement
- No privilege expansion
- No broad dashboard redesign

The supplied R7 artifact is a compact upgrade delta, so R9 follows that packaging model and requires an installed exact R7 baseline.

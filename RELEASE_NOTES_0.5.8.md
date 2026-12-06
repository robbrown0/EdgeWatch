# EdgeWatch 0.5.9 release notes

EdgeWatch 0.5.9 adds an externally governed administration plane using Microsoft Entra application roles, plus dashboard consistency and topology fixes.

## Added

- Exact role enforcement for `EdgeWatch.Admin` and `EdgeWatch.Viewer`
- Rejection of unassigned, Default Access, and unknown roles
- Role display in the signed-in account drawer and active-user roster
- Admin-only configuration console under the settings gear
- Validated editing of the private `site.toml` overlay
- Write-only replacement and explicit clearing for supported credentials
- Root-owned, socket-activated administration helper with automatic runtime validation and rollback
- Explicit local-stream count and local client drill-down

## Fixed

- Dependency-topology text is wrapped, truncated, and clipped within node boundaries
- Technical evidence field labels use consistent human-readable capitalization
- Boolean and enabled/disabled evidence values use consistent `Yes` and `No` display

## Security boundaries

- Role checks are enforced by the backend on every protected route
- Existing secret values are never returned to the browser
- The unprivileged web service cannot read the root-only secrets file
- The privileged helper accepts only known configuration sections and supported secret operations
- Configuration writes are atomic, backed up, validated, and rolled back if EdgeWatch does not return healthy
- Client-supplied identity headers remain stripped by Caddy before trusted oauth2-proxy values are copied

## Release engineering

- Upgrade validation tests both accepted roles and rejects Default Access
- Tests run as root and the unprivileged EdgeWatch service account
- Simulated installation covers successful activation and forced post-activation rollback
- Browser acceptance covers administrator and viewer experiences at desktop and mobile widths

## Additional administration hardening

- Administration transactions are capped at 100 records and configuration backups at 200 files.
- Caddy activity log paths submitted through the console must remain under `/var/log/caddy`.
- Installer simulations use a self-contained sanitized 0.5.7 fixture and the active EdgeWatch Python environment, so package tests remain portable to the VPS.

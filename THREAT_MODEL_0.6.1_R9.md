# EdgeWatch 0.6.1 R9 Threat Model Addendum

## Admin response exhaustion

An authenticated administrator could request a response large enough to pressure the socket protocol. R9 bounds requests and responses, caps Connection Intelligence pages, validates cursors, and drains oversized messages before closing so the helper does not fail noisily.

## Cursor manipulation

Cursors are opaque base64url JSON with a version, bounded fields, frozen row ceiling, sort boundary, and query fingerprint. Malformed, oversized, version-mismatched, or filter-mismatched cursors are rejected.

## Privilege boundary

The unprivileged web process cannot run arbitrary systemctl commands. Privileged work remains limited to known helper actions through the root-owned socket-activated service. No shell execution is added.

## Configuration migration

The installer backs up protected files, validates TOML before replacement, preserves ownership and mode, and uses atomic replacement. Rollback restores the exact protected pre-upgrade state.

## Optional dependency handling

Failure to install conntrack does not cause unsafe partial activation. The capability is reported as unavailable and forwarded-flow visibility is explicitly reduced.

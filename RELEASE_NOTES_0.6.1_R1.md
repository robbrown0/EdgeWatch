# EdgeWatch 0.6.1 R1 release notes

## Baseline

This release is built only from finalized EdgeWatch 0.6.0 R6 plus the live R6 build-card hotfix. The installer rejects R5, earlier revisions, and an R6 source that does not contain both hotfix markers.

The build-card hotfix is permanently included in the 0.6.1 R1 release source. No after-install patch is required.

## Viewer Dashboard and Connection Intelligence

- The Viewer dashboard section is now named **EdgeWatch Connections**.
- The subtitle is **Live clients and services currently connected through this EdgeWatch node.**
- Summary counts use remote clients and active connections rather than sockets.
- Map route, marker, connection-card, badge, detail, activity, and legend colors share one normalized display-state mapping.
- Direction is represented independently from status color through dashed, dotted, dash-dot, and faded route treatments.
- Cards and public map markers are clickable and use one shared selected-connection state.
- Selection survives live refresh while the connection remains present.
- Selected routes are emphasized, unrelated routes are dimmed, recently ended routes are faded, and remote markers remain clustered.
- Viewer-safe reputation and protection context is shown without raw provider responses, credentials, or administrator controls.
- A compact read-only **Edge Protection** card and bounded **Recent Protection Activity** feed are included.
- Administrative actions remain beneath the gear icon and continue to require EdgeWatch.Admin authorization.

## Build identity and browser cache correction

One authoritative `edgewatch.build` module defines version, revision, build label, and static asset cache identifier. Generated release files, health output, rendered HTML, the Viewer build card, installer validation, diagnostics, and static asset references derive from that source.

The active identity is:

```text
version = 0.6.1
revision = R1
build = 0.6.1 R1
asset_cache_key = 0.6.1-r1
```

Existing browser sessions receive R1 asset URLs after upgrade without requiring users to clear Safari history or website data.

## Preserved behavior

- Intelligent Blocking behavior and configuration are preserved exactly.
- Active firewall rules, active blocks, block history, allow exceptions, provider credentials, protection policies, and role assignments are not reset or reinterpreted.
- Existing Shadow, Enforce, Disabled, emergency kill switch, deterministic blocking, reputation-assisted blocking, duration, Active Blocks, allow-exception, provider, and Administration behavior remains in place.
- No new enforcement logic is introduced.
- No behavioral telemetry, behavior database, AI, continuity capsule, trust-fracture detection, or behavioral baseline is included.

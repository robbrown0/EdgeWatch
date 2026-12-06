# EdgeWatch 0.6.1 R5 Release Notes

## Release status

EdgeWatch 0.6.1 R5 replaces the withdrawn R3 release candidate. R3 was never accepted because its installer performed a one-shot health request immediately after restarting the web service. A normal Uvicorn startup delay caused a false failure and the rollback validator repeated the same error.

R5 has a new immutable identity. The R3 archive and checksum must not be reused or renamed.

## Scope

R5 is a UI and installer maintenance release built only from the finalized EdgeWatch 0.6.1 R2 baseline. It does not change database schemas, reputation or protection history, OAuth settings, systemd units, Caddy configuration, GeoIP databases, offline map assets, configuration, secrets, or private deployment overlays.

## World Map ownership and refresh stability

`app.js` and `maplibre-edgewatch.js` are the sole World Map owner. Viewer Dashboard remains the sole owner of the public connection cards and read-only connection details, but it does not create, clear, replace, fit, or refresh MapLibre state.

The World Map now keeps:

* one MapLibre instance
* stable GeoJSON source and layer identifiers
* one fixed cyan dashed route layer
* route width 2 and dash array `[6, 4]`
* fixed peer radius 7
* fixed cluster radius 11
* one initial camera fit
* camera preservation during normal refreshes and connection selection
* World Map as the default
* Edge Topology only when explicitly selected by the user
* the selected map mode across snapshot and visibility refreshes

The R2 inline render-stability shim is removed. It was independently controlling map mode, observers, dimensions, synthetic clicks, and scroll restoration.

## GeoIP accuracy areas retained

The shaded GeoIP accuracy areas are not a new R2 or R3 feature. They were part of the original MapLibre implementation and represent the MaxMind location accuracy radius.

R5 retains that older behavior in its own stable source and two stable layers:

* `edgewatch-accuracy`
* `edgewatch-accuracy-fill`
* `edgewatch-accuracy-line`

The accuracy area remains subtle and does not control endpoint size or route width. It is not amplified when a connection is selected. Connection counts cannot enlarge the accuracy area, endpoint dot, cluster dot, or route.

## Connected-device information retained

R5 preserves the R2 Viewer experience, including display name, activity, service, location, state, protection status, reputation indicator, direction, IP address, active connection count, and the read-only detail drawer.

The `EdgeWatchViewerDashboardOwnsConnections` guard remains in place, so the public connection list cannot alternate with legacy cards during refresh.

## Streaming Activity layout

Streaming Activity is directly above the map in HTML document order. Playing-content cards come first. The statistics below them are:

* Streams
* Direct Play
* Direct Stream
* Transcode
* Estimated Bandwidth

Existing calculations, stream classification, click behavior, empty state, and local versus remote semantics are unchanged.

## Installer readiness correction

After `systemctl restart`, R5 waits up to 90 seconds for the exact expected health identity. Connection refusals, timeouts, and temporarily stale release identities are retried. The same readiness function validates R2 after automatic rollback.

A terminal timeout prints service status and recent journal output before reporting failure.

## Release acceptance model

R5 is not called user accepted by automated testing alone. The package includes an acceptance matrix and a human UAT checklist. Automated build gates include the full regression suite, repeated-refresh browser acceptance, package and manifest checks, deterministic activation and rollback simulations, and a real EdgeWatch Uvicorn process test with delayed startup, held dashboard connection shutdown, successful activation, failed startup, and real process rollback.

# EdgeWatch 0.6.1 R5 Test Report

## Release status

EdgeWatch 0.6.1 R5 is an automated-test-passed UAT candidate. Human user acceptance remains pending until the included UAT checklist is completed through the normally authenticated dashboard.

The withdrawn R3 archive must not be reused. R5 has a new immutable identity and corrects the R3 installer readiness defect.

## Release identity

Target identity verified:

```text
VERSION: 0.6.1
REVISION: R5
build: 0.6.1 R5
asset_cache_key: 0.6.1-r5
```

## Baseline verification

The uploaded compact R2 baseline and matching external checksum were verified before extraction.

```text
archive: edgewatch-0.6.1-r2-chatgpt-baseline-20260716T155615Z.tar.gz
SHA-256: 11a6f3f0aa49fe2b1e8a2ac6265c108d99a83486fcfec2a4b39da777dcac2fd4
external checksum: PASS
compact internal MANIFEST.sha256: PASS, 259 entries
retained full R2 manifest: present, 1,324 entries
```

The source identified exactly as EdgeWatch 0.6.1 R2 with cache key `0.6.1-r2`, and contained the required `EdgeWatchViewerDashboardOwnsConnections` marker.

## Source and regression gates

| Gate | Result |
| --- | --- |
| Full Python regression suite | PASS, 318 tests |
| Changed JavaScript syntax | PASS, 4 files |
| Changed Python compilation | PASS |
| R5 UI contract tests | PASS |
| Deterministic MapLibre refresh harness | PASS, 20 refreshes |
| Chromium browser acceptance | PASS, 20 refreshes |
| Private literal scan | PASS |
| Private file scan | PASS |
| Obsolete one-off R2 cache suffix in production source | Not present |

The full Python suite emitted a small number of pre-existing `ResourceWarning` messages for test-owned SQLite connections. No test failed and no R5 gate was weakened.

## Map regression results

The deterministic controller harness and Chromium acceptance both confirmed:

```text
map instances: 1
refreshes: 20
route width: 2
route dash array: [6, 4]
peer radius: 7
cluster radius: 11
initial source count: 5
refreshed source count: 5
initial layer count: 11
refreshed layer count: 11
initial handler count: 22
refreshed handler count: 22
automatic camera fits: 1 initial fit only
GeoIP accuracy source: present
GeoIP accuracy layers: 2
GeoIP accuracy polygons: 2 browser fixtures
accuracy polygon geometry: 49 closed points
```

The tests also confirmed:

* World Map is selected by default.
* Normal refreshes do not refit or move the camera.
* User-selected Edge Topology persists across snapshot and visibility refreshes.
* Returning to World Map does not trigger another automatic fit.
* Viewer connection cards remain present and legacy public cards remain absent.
* Map selection opens the Viewer-owned read-only connection detail drawer.
* GeoIP accuracy areas remain a separate, low-opacity visualization.
* GeoIP accuracy radius does not control route width, endpoint radius, or cluster radius.
* Selection and repeated refreshes do not enlarge accuracy areas, endpoint markers, clusters, or routes.

## Streaming Activity acceptance

Chromium acceptance passed at desktop, tablet, and mobile widths.

* Streaming Activity precedes the map in actual document order.
* Playing-content cards precede the statistics row.
* The five statistics labels are exactly Streams, Direct Play, Direct Stream, Transcode, and Estimated Bandwidth.
* No horizontal document overflow occurred at 1440 px, 768 px, or 390 px widths.
* Accessibility order follows the document order.

## Browser acceptance boundary

Browser acceptance status: PASS with a documented vendor boundary.

The actual R5 dashboard HTML, CSS, `app.js`, Viewer Dashboard JavaScript, and `maplibre-edgewatch.js` ran in Chromium. The compact development baseline intentionally omitted the offline PMTiles archive and the separately shipped MapLibre vendor runtime, so those two immutable dependencies were represented by a deterministic API-compatible browser test double. The R5 map controller, ownership logic, GeoJSON source updates, layer definitions, accuracy polygons, camera behavior, refresh behavior, card rendering, and responsive layout were exercised in the browser.

No console errors, page errors, or request failures were recorded.

## Package contract

| Gate | Result |
| --- | --- |
| Package manifest | PASS, exact 60-entry tree before final archive staging |
| Payload manifest | PASS, exact 24-file delta |
| R2 replacement-file checksum contract | PASS, 13 pre-existing files |
| Package contract unit tests | PASS, 10 tests |
| Shell syntax | PASS |
| Package Python syntax | PASS |
| Package JavaScript syntax | PASS |
| No map assets or full baseline embedded | PASS |
| No virtual environment, runtime database, backup, cache, or private deployment file embedded | PASS |
| Package tree size gate | PASS, below 25 MiB |

The final archive is re-extracted and verified again after packaging. The external SHA-256 value is published in the adjacent checksum file.

## Deterministic activation and rollback simulations

A successful deterministic activation simulation passed from exact finalized R2 to R5. It confirmed target identity, atomic current-link activation, protected changed-file backup creation, private overlay preservation, and external configuration and data hash preservation.

Rejection tests passed for:

* R1 baseline
* R5 reapplication
* modified or mismatched required R2 files through the checksum contract

Forced rollback simulations passed at every required boundary:

* after non-static patching
* after static installation
* after web-service restart
* after R5 health validation

Each forced failure restored the exact R2 current link. The source R2 tree hash, external configuration hash, external data hash, and simulated private `site.toml` and `secrets.toml` overlay hashes remained unchanged. Failed R5 target directories were removed, while the protected pre-upgrade backup remained available.

## Real process installation and rollback tests

The exact package installer was also run against genuine EdgeWatch Uvicorn processes, rather than a permanently running fake HTTP endpoint.

The lifecycle harness provided the same `systemctl` command contract used by the installer and exercised three real-process cases:

1. Successful R2 to R5 activation with a live dashboard connection held open during shutdown. The harness observed the forced stop timeout, launched a new R5 process, received transient connection refusals while Python and Uvicorn initialized, retried readiness, and validated exact R5 health identity.
2. A forced failure after R5 health validation. The installer atomically restored R2, launched a new R2 process, waited through startup, and validated exact R2 health identity.
3. A forced R5 process startup failure before the HTTP listener bound. The installer detected the readiness timeout, captured diagnostics, restored R2, launched a new R2 process, and validated exact R2 health identity.

The expected real process sequences were observed:

```text
successful activation: R2, R5
post-health rollback: R2, R5, R2
failed-startup rollback: R2, attempted R5, R2
```

External configuration, runtime data, private overlays, and the original R2 release tree retained their hashes.

## Installer readiness correction

The withdrawn R3 installer made one HTTP request immediately after `systemctl restart`. The production journal showed that R3 received only about 137 milliseconds before rollback, while normal R2 Uvicorn startup took about 2.27 seconds.

R5 waits up to 90 seconds for the exact expected health identity during both activation and rollback. Connection refusals, timeouts, and temporarily stale identities are treated as not ready yet. A terminal timeout prints service status and recent journal output before reporting failure.

## Production scope confirmation

R5 does not include or modify:

* database schemas or migrations
* reputation or protection history
* OAuth configuration
* Caddy configuration
* systemd units
* GeoIP databases
* offline map data
* private site configuration or secrets

The installer restarts only `edgewatch-web.service` and retains the immediate R2 release for rollback.

## Remaining acceptance boundaries

The build container does not run a booted systemd as PID 1, so the real-process lifecycle test used a systemctl-compatible process manager. It did exercise actual EdgeWatch Uvicorn stop, delayed start, failed start, health polling, atomic activation, and rollback behavior. It did not claim to be a booted-systemd integration test.

No live production server was modified during the build. The exact final archive still requires installation in the normal EdgeWatch environment and completion of `UAT_CHECKLIST_0.6.1_R5.md`. Until that checklist is accepted, R5 is a UAT candidate rather than a human-accepted production release.

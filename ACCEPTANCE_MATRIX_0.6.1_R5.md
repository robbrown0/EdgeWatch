# EdgeWatch 0.6.1 R5 Acceptance Matrix

This matrix separates developer tests, deterministic simulations, real process tests, browser acceptance, and human UAT. A pass in one category does not stand in for another.

| Requirement | Implementation | Automated evidence | Acceptance owner |
| --- | --- | --- | --- |
| Exact finalized R2 only | Identity, manifest, and 13 required replacement-file hashes | Baseline rejection and modified-R2 tests | Release engineering |
| New immutable release identity | Version 0.6.1, revision R5, cache key 0.6.1-r5 | Identity and rendered-cache tests | Release engineering |
| One World Map owner | `app.js` plus `maplibre-edgewatch.js` | Source contract and browser test | Frontend review |
| One public connection-list owner | Viewer Dashboard with ownership guard | Source contract and browser card-count test | Frontend review |
| Fixed cyan route | Width 2, dash `[6, 4]` | 20-refresh deterministic and browser tests | Frontend review |
| Fixed endpoint and cluster size | Peer radius 7, cluster radius 11 | 20-refresh deterministic and browser tests | Frontend review |
| Original GeoIP accuracy retained | Stable accuracy source, fill, and line layers | Polygon geometry and 20-refresh tests | Frontend review and UAT |
| No camera jumps | Initial fit only, explicit Fit retained | Camera-call count across refresh and selection | Frontend review and UAT |
| Stable map mode | World default, explicit topology selection persists | Snapshot and visibility browser tests | Frontend review and UAT |
| Streaming Activity placement | Actual HTML order above map | DOM order and responsive browser tests | Frontend review and UAT |
| Cards before statistics | Playing cards precede five required metrics | DOM and label tests | Frontend review and UAT |
| Real service readiness | Retry exact health identity for up to 90 seconds | Delayed real Uvicorn startup test | Release engineering |
| Real process shutdown condition | Held live dashboard connection during restart | Forced stop timeout observed in E2E harness | Release engineering |
| Automatic rollback | Atomic R2 restoration and same readiness loop | Real Uvicorn post-health rollback and failed-startup rollback | Release engineering |
| Data and configuration preservation | No migration, external state outside payload | Hash checks in simulations and real process tests | Release engineering |
| Browser behavior | Actual HTML, CSS, app, Viewer Dashboard, and map controller | Chromium desktop, tablet, mobile, 20 refreshes | QA |
| Human usability | Visual appearance and interaction in normal deployment | `UAT_CHECKLIST_0.6.1_R5.md` | Rob |

## Promotion rule

The archive may be issued as an R5 UAT candidate only after every automated release gate passes against the exact packaged archive. Production acceptance remains pending until the human UAT checklist is completed on the deployed candidate.

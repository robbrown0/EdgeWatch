# EdgeWatch 0.6.0 R5 Release Notes

R5 supersedes R1, R2, R3, and R4.

## Corrective changes

- Supports direct upgrades from 0.5.9 R14 and 0.6.0 R2, R3, or R4.
- Carries forward the production Live Activity limit of 50 groups and removes bulky observation details from polling responses.
- Clears stale failed `edgewatch-admin@...service` records only after the current admin socket and activation have validated.
- Loads the Administration build label from `/healthz` instead of displaying a stale hard-coded R14 build.
- Shows the actual Intelligent Blocking mode in Reputation views and removes misleading R14-only enforcement wording.
- Corrects the 1024px tablet Live Activity layout by stacking controls above an independently scrolling result pane and using a two-column filter grid.
- Adds automated UI, payload, package, activation, rollback, and tablet browser regression coverage.

No Intelligent Blocking thresholds or enforcement safety boundaries changed.

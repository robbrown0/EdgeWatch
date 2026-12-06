# EdgeWatch 0.6.1 R9 Test Evidence

## Baseline verification

- Supplied archive SHA256 expected: `4cec67048016144de3f4e278d346189605263247ee24a0cd12e44609531d1872`
- Supplied archive SHA256 computed: `4cec67048016144de3f4e278d346189605263247ee24a0cd12e44609531d1872`
- Result: exact match

## Automated evidence

- 24 automated tests passed
- 2 deterministic installer scenarios passed
- 83-entry package manifest verified exactly
- 51-entry payload manifest verified exactly
- Python, JavaScript, and shell syntax checks passed

The automated tests cover package identity, private-data scanning, bounded admin protocol behavior, response draining, page-size limits, cursor validation, filters, active-only pagination, concurrent inserts, additive overlay semantics, comment preservation, optional service detection, conntrack present and reduced-capability paths, topology freshness, missing service evidence, idempotent activation, and rollback.

## Evidence boundary

The supplied R7 artifact is a compact upgrade delta. The build sandbox does not contain the inherited complete R7 installed tree and does not run the user's production Ubuntu host, systemd, Caddy, oauth2-proxy, or a real browser. Those checks are intentionally not marked passed. The R9 installer runs installed-tree tests during staged validation and activation, and `UAT_CHECKLIST_0.6.1_R9.md` lists the required host acceptance checks.

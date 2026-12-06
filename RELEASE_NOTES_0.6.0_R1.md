# EdgeWatch 0.6.0 R1 Release Notes

EdgeWatch 0.6.0 R1 introduces the Intelligent Blocking Foundation and consolidates Administration under the gear workspace.

## Safety defaults

- Reputation influence defaults to **Shadow** after an R14 upgrade.
- Existing deterministic protection remains active.
- Reputation cannot independently create a block.
- External providers are never called synchronously in the request or firewall enforcement path.
- Automatic reputation-assisted blocks are temporary and use approved duration buckets.
- No AI, behavioral telemetry, quarantine, identity-provider integration, or cross-node trust sharing is included.

## Administration

Active Block IP addresses open one canonical detail panel with one shared action group.  Block, Allow for 24 Hours, and Allow Indefinitely use consistent dimensions and state handling.  Reputation Live Activity now uses persistent controls and an independently scrolling results pane.

## Intelligent Blocking

The protection subsystem now stores versioned decisions, centralized risk contribution rules, duration factors, enforcement outcomes, and policy configuration in protection.db.  reputation.db remains separate and read-only to the synchronous decision path.

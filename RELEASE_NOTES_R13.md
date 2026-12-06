# EdgeWatch 0.5.9 R13 Release Notes

EdgeWatch 0.5.9 R13 is a reputation architecture correction and foundation release built exclusively from R12.

## What changed

* R13 corrects IPv6 provider eligibility handling. GreyNoise Community is never called for IPv6, and unsupported lookups are represented as not applicable rather than errors.
* R13 adds observation provenance and direction.
* R13 distinguishes inbound clients from outbound dependencies.
* R13 improves corroboration language and scoring transparency.
* R13 updates the Reputation Providers interface to match the EdgeWatch theme.
* R13 adds a root-only pre-migration recovery archive covering configuration, secrets, and every EdgeWatch SQLite database.
* R13 adds safe reputation diagnostics and bounded detailed-observation retention.
* R13 preserves normalized provider evidence for future deterministic decision work.

## Safety boundary

* R13 remains observe-only.
* R13 reputation evidence does not create or modify blocks.
* Reputation cannot alter protection thresholds, exceptions, firewall rules, or collection behavior.
* Provider failures remain isolated and produce unknown evidence, not malicious evidence.

## Score direction

* Reputation score: 100 is best and 0 is worst.
* Reputation risk: 100 is worst and 0 is best.
* Reputation risk always equals 100 minus reputation score.

# EdgeWatch 0.5.9 R14 Release Notes

EdgeWatch 0.5.9 R14 is an in-place stabilization release built only from the working 0.5.9 R13 release.

## Reputation corrections

- Normalizes AbuseIPDB and GreyNoise evidence into provider-neutral database columns.
- Rebuilds aggregate reputation score and reputation risk in one transaction after provider processing.
- Defines reputation score as 100 best and reputation risk as 100 worst.
- Backfills existing R12 and R13 provider rows locally from stored provider details without external requests.
- Records unknown values as NULL instead of silently converting them to false or zero.
- Skips GreyNoise Community processing for IPv6 without an HTTP request, provider query ledger entry, quota use, or error implication.
- Corrects Caddy request attribution so HTTPS activity uses request-derived service context and port 443 instead of a socket matched only by remote IP.

## Administration visibility

The existing Administration reputation area now contains Configuration, Live Activity, and Provider Health views. Live Activity uses bounded five-second cursor polling, grouping, filters, pause and resume, manual refresh, and expandable IP evidence. Provider Health includes provider counters, cache state, queue state, retention, storage, and schema diagnostics.

## Safety boundary

- Reputation remains observe-only.
- No reputation data affects automatic blocking.
- Reputation does not create, extend, shorten, or remove firewall blocks.
- No AI is included.
- No behavioral telemetry is included.
- The main dashboard is unchanged.

# EdgeWatch 0.5.9 R14 Architecture Notes

R14 keeps reputation data in `/var/lib/edgewatch/control/reputation.db`. Protection state remains in `protection.db` and is not joined to reputation enforcement.

## Processing model

1. A local observation is stored with provenance and redacted request context.
2. Provider eligibility is evaluated by provider and address family.
3. Cached evidence is reused when valid.
4. Eligible provider requests are bounded by the existing local quota ledger.
5. Provider-specific JSON is retained, while normalized fields are stored in provider-neutral columns.
6. Provider rows and the aggregate interpretation are committed in one transaction.
7. Processing events are retained for the administrator timeline.
8. Reputation remains observe-only and cannot call protection or firewall operations.

## Administration model

The browser uses the existing authenticated Administration workspace. Read-only reputation APIs require `EdgeWatch.Admin`. Live activity uses cursor polling every five seconds and bounded indexed queries. The existing manual refresh endpoint remains protected by the action header and same-origin mutation policy.

## Service attribution

Caddy observations use explicit site and route data, hostname mapping, request scheme, listener information, and the configured service registry. They do not borrow local port or process context from another socket merely because the remote IP is identical.

# EdgeWatch 0.6.1 R7 Architecture

## Design goals

R7 adds defensible connection intelligence without replacing the R5 dashboard owner, map owner, protection engine, or reputation semantics. Unknown evidence remains unknown. Each flow is independently identified and classified.

## Pipeline

1. The existing collector produces the normal EdgeWatch snapshot.
2. `ConnectionIntelligenceEngine` obtains host socket data and local-address evidence.
3. Direct procfs enrichment is attempted for visible socket ownership.
4. Unresolved selectors are sent in bounded batches to the protected attribution socket.
5. Conntrack evidence is normalized separately for forwarded or NATed traffic.
6. Route, interface, neighbor, configured peer alias, DNS, GeoIP, and service-port evidence are attached.
7. Stable flow identities are generated.
8. `FlowStorage.observe` opens, updates, compacts, and closes lifecycle rows.
9. Viewer aggregates are read from `connections.db` when available, with an unchanged R5 fallback.
10. Admin diagnostics use an existing protected helper pattern and strict allowlists.

## Trust boundaries

- Public HTTPS and OAuth remain outside the web service.
- Local unauthenticated HTTP remains protected and returns 401 or 403 for protected APIs.
- The web service is unprivileged and reads normalized data.
- The agent coordinates collection but does not expose arbitrary procfs access.
- The attribution helper is root, read-only, socket-activated, request bounded, and isolated.
- Device aliases require Admin role and the existing mutation action boundary.

## Stable flow identity

The flow key uses the strongest available combination of protocol, family, network namespace, local and remote tuples, socket inode, socket cookie, conntrack identity, PID plus process start time, interfaces, and NAT tuples. A SHA-256-derived opaque flow ID is stored. Aggregate identity groups presentation relationships without collapsing distinct active sockets.

## Lifecycle

A first observation creates an `open` event. Repeated unchanged observations increment `sample_count` and update `last_observed` without adding duplicate lifecycle events. Material changes create an `update` event. Successful source collection closes previously active flows absent from the current source set. Failed collection does not close flows from that source.

## Origin classification

- `local_process`: host namespace socket owned by a host process.
- `forwarded_client`: conntrack evidence shows another source routed or NATed through EdgeWatch.
- `reverse_proxy_client`: inbound connection accepted by a recognized local proxy.
- `container_or_namespace`: nonhost namespace or container evidence exists.
- `observed_network_flow`: normalized external telemetry source.
- `origin_unknown`: evidence is insufficient.

## Direction model

Direction is stored per flow, not per remote IP. Evidence can include local address ownership, listener ports, conntrack original and reply tuples, interfaces, and origin class. User-facing labels remain separate from normalized keys.

## Device identity

R7 supports administrator aliases, configured WireGuard peer aliases, source address, route and interface evidence, neighbor MAC evidence when visible, and container identities. Reverse DNS is never treated as confirmed. The schema preserves evidence and confidence and does not require an identity match for collection.

## DNS and provider classification

Only configured nonsecret identity hostnames are resolved. A and AAAA evidence is cached with TTL and expiration. Several names per address and several addresses per name are retained. Provider, infrastructure provider, service family, likely activity, reputation, and protection remain separate concepts. R7 does not classify every Microsoft address as an identity endpoint.

## Reverse proxy model

Inbound client sockets to recognized local proxies can be labeled `reverse_proxy_client`. Outbound sockets remain local proxy upstream flows. Exact request correlation is not claimed unless safe nonsecret evidence is available. No query strings, headers, cookies, codes, tokens, bodies, or TLS contents are collected.

## External telemetry model

`observed_network_flow` is represented through a normalized observation contract with explicit `telemetry_source`. R7 defines the interface and deterministic test adapter behavior. NetFlow, IPFIX, sFlow, mirror, firewall, router, and cloud adapters remain future work unless separately configured and validated.

## Failure behavior

Attribution, conntrack, DNS, provider, or lifecycle failure is recorded and isolated. Primary EdgeWatch collection continues. Missing normalized data causes Viewer fallback to R5 rather than a blank dashboard.

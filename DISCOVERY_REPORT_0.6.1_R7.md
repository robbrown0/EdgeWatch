# EdgeWatch 0.6.1 R7 Discovery Report

## Baseline

The sole source baseline is the exact reconstructed EdgeWatch 0.6.1 R5 source tree, produced from the verified R2 development baseline plus the verified R5 compact delta. Installation qualification separately uses the exact 1,336-entry finalized production R5 installed manifest. Development-only provenance files are not assumed to exist in the installed release.

## Files and functions involved

| Area | Files and primary functions |
|---|---|
| Collection | `edgewatch/collector.py`, `edgewatch/agent.py`, `Collector._connections`, `agent.run` |
| Socket parsing | `edgewatch/parsers.py`, `SocketFlow`, `parse_ss_connections` |
| New intelligence coordinator | `edgewatch/connection_engine.py`, `ConnectionIntelligenceEngine.collect` |
| Process attribution | `edgewatch/flow_intelligence.py`, `enrich_socket_flow`; `edgewatch/attribution_client.py`; `edgewatch/attribution_helper.py` |
| Forwarded traffic | `edgewatch/flow_sources.py`, `parse_conntrack`, `forwarded_observation`, `RouteResolver` |
| Stable identity and classification | `edgewatch/flow_intelligence.py`, `stable_flow_identity`, `socket_observation`, `classify_service` |
| DNS evidence | `edgewatch/dns_evidence.py`, `DnsEvidenceResolver` |
| Lifecycle database | `edgewatch/flow_storage.py`, `FlowStorage.initialize`, `observe`, `viewer_aggregates`, `query`, `prune` |
| Viewer repository and DTO | `edgewatch/viewer.py`, `ViewerRepository.connection_summaries`, `connection_detail` |
| API and authorization | `edgewatch/web.py`, Viewer connection detail and Admin connection diagnostic routes |
| Admin helper boundary | `edgewatch/admin_helper.py`, allowlisted connection diagnostic and device-alias actions |
| Viewer UX | `edgewatch/static/viewer-dashboard-0.6.1-r1.js`, `.css`, `app.css` |
| Production units | `deploy/edgewatch-agent.service`, `edgewatch-attribution.socket`, `edgewatch-attribution@.service` |
| Installer inputs | Exact R5 manifest and compact R7 payload |

## Current R5 behavior

R5 collects established socket samples and aggregates public peers primarily by remote address. It correctly preserves direction in the production OAuth proxy example, but the Viewer consumes peer aggregates rather than stable flow lifecycles. Process ownership can be absent under production confinement. Singular display assumptions do not consistently consume the plural `processes`, `services`, `local_ports`, `remote_ports`, and `connection_samples` fields. Repeated samples can appear connection-like even when they represent the same persistent socket.

R5 has one Viewer connection-list owner, one World Map owner, fixed cyan routes and endpoint dots, restrained GeoIP accuracy areas, stable camera behavior, and fixed Streaming Activity placement. Those ownership contracts are retained.

## Gaps addressed in R7

1. No stable per-socket lifecycle identity.
2. No explicit origin type across local, forwarded, proxy, container, observed, and unknown traffic.
3. Incomplete process, cgroup, unit, namespace, and container attribution.
4. No normalized forwarded conntrack model with original and translated tuples.
5. No lightweight device alias and evidence model.
6. No TTL-aware configured-endpoint DNS evidence.
7. No versioned normalized Viewer connection DTO.
8. No safe Admin connection diagnostics.
9. Generic location and service labels can conceal important distinctions.
10. Repeated samples are not clearly separated from distinct flows.

## Proposed architecture

R7 adds a parallel connection-intelligence pipeline. The existing R5 snapshot and peer model remain available as the compatibility fallback. The agent collects host socket and conntrack evidence, normalizes it, stores lifecycle state in `connections.db`, and exposes normalized aggregates through the existing authenticated Viewer API. A narrow socket-activated root helper is used only for ownership fields the confined collector cannot resolve directly.

The protection and reputation engines remain independent. Provider identity does not permit or block traffic. External flow sources use a normalized adapter boundary, but R7 does not claim an adapter is implemented unless real source data is available.

## Database impact

A new database is created at `/var/lib/edgewatch/control/connections.db`. Schema version 1 is additive and idempotent. It contains flow lifecycle, compact lifecycle events, device aliases, DNS evidence, and provider-catalog state. Existing EdgeWatch databases are not repurposed or modified. WAL mode and bounded indexed queries are used. The agent treats database failure as nonfatal to primary snapshot collection.

## Security and privilege impact

The agent retains its existing root service context and current capability set. A new helper runs per request through a protected Unix socket owned by `root:edgewatch` with mode `0660`. It accepts only bounded socket tuple, inode, and cookie selectors. It rejects arbitrary PIDs, paths, commands, command lines, environment access, and process-memory access. The helper is read-only and has no shell interpolation.

The candidate helper unit bounds capabilities to `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE`. Real systemd UAT must prove whether `CAP_SYS_PTRACE` is required under the target kernel and hidepid configuration. It must be removed if the same acceptance result is achieved without it.

## Installation impact

The compact installer accepts finalized R5 only, clones R5 into a new immutable R7 release, applies the delta atomically, backs up affected databases and unit files, installs the two helper units and updated agent unit, performs additive database initialization, switches `current`, starts the helper socket, restarts affected services, and uses bounded readiness polling. Automatic rollback restores R5 and prior unit files on failure.

## Compatibility impact

The Viewer uses the normalized model when `connections.db` exists and contains flows. Otherwise it returns the original R5 connection model. Missing optional fields are safe. Existing map ownership, Streaming Activity placement, roles, protection, reputation, offline maps, private overlays, secrets, and production databases are not packaged or replaced.

## Test strategy

Tests are classified as Unit, Mocked, Simulated, Deterministic harness, Real process, Real network, Real routing, Real systemd, Real installation, Real rollback, Real browser, or Human UAT. The build environment supports the first six categories except privileged routed topologies, plus real Chromium. Real systemd, routed multi-host, exact installation, and exact rollback remain UAT gates on a booted Ubuntu host.

## Risks and mitigations

| Risk | Mitigation |
|---|---|
| PID reuse or socket close race | Stable identity includes socket and process-start evidence; unresolved races retain explicit failure reasons. |
| Forwarded traffic mislabeled local | Conntrack observations use `forwarded_client` and never assign a local application process. |
| Proxy client and upstream confused | Client-side and upstream flows remain separate; correlation confidence is explicit. |
| Secret leakage | Allowlisted metadata only, recursive sensitive-key scanning, no environment, command-line, body, query, token, or cookie collection. |
| UI regression | Existing ownership markers and map contracts are unchanged and tested in Chromium across 20 refreshes. |
| Database growth | Lifecycle compaction, bounded events, retention pruning, indexed queries, and 10,000-flow soak. |
| Privilege expansion | Dedicated socket helper, bounded requests, protected permissions, per-request service, and UAT capability reduction check. |
| Unavailable attribution or DNS | Failure is visible but does not stop snapshot collection. |

## Stop conditions

Release promotion stops if exact R5 provenance fails, a manifest fails, a private literal or secret enters the delta, authorization or R5 UI ownership regresses, a migration is not rollback-safe, helper privilege cannot be justified, traffic not observed by EdgeWatch is fabricated, or a simulated result is used to claim a real gate.

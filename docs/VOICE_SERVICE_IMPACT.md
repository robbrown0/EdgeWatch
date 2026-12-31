Voice calls use the current snapshot's topology and endpoint results to name up to three unavailable services. Higher `topology_services.impact_priority` values are spoken first; the default is 50 and 0 omits a service from voice impact summaries. An optional `impact_label` supplies a short spoken service name without changing dashboard labels.

Set `critical_when_unavailable = true` on a user-facing topology service to create one Critical availability finding when every configured endpoint path has a fresh, confirmed failure. This makes a sustained application outage eligible for Critical-only voice escalation even when its WireGuard tunnel is healthy. The flag defaults to false and requires a TOML boolean. Priority controls spoken ordering, independently of escalation.

For services whose public aliases or paths are all required, also set `critical_when_degraded = true`. A confirmed failed required path then creates a Critical degraded-access finding even if another path works; the call identifies the failed path. This flag also defaults to false and requires a boolean. With `check_policy = "any"`, a healthy failover path serves users and prevents degraded-access escalation. All confirmed failed paths still trigger complete-outage escalation.

Existing endpoint retry confirmation and the voice escalation delay still apply. A healthy alternate path prevents a complete-outage finding; missing, pending or stale evidence remains unknown. An intentionally idle standby does not trigger an outage while the primary is healthy. Telemetry failures alone are insufficient. If a related tunnel is also Critical, its call includes service impact and dependent service calls are suppressed; dashboard findings remain visible. If the tunnel recovers while the application is still down, the application enters its own normal escalation delay.

For tunnel incidents, EdgeWatch associates services through explicit `peer_name` mappings or the existing check URLs, proxy routes and WireGuard allowed IPs. It does not query extra endpoints while placing a call. A failed tunnel alone is not proof that an application is unavailable. All configured service checks must have confirmed failures; a healthy alternate path keeps that application out of the unavailable list. Pending retries, missing checks and stale results remain unknown. When no named outage is confirmed, the call explains whether monitored services are still reachable or impact is still being checked.

Impact is refreshed from the current snapshot immediately before each call, including retries. The normal incident acknowledgement, snooze, recovery, daily-limit and credential protections remain unchanged. Recorded sentence fragments preserve natural speech while allowing the service shortlist to change. An uncached custom service sentence uses local speech fallback. No live speech-provider dependency is added.

Example topology entry:

```toml
[[topology_services]]
name = "Music"
peer_name = "Media host"
check_names = ["Music backend"]
impact_priority = 85
impact_label = "Music service"
critical_when_unavailable = true
critical_when_degraded = true
```

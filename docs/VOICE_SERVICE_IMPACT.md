Voice calls use the current snapshot's topology and endpoint results to name up to three unavailable services. Higher `topology_services.impact_priority` values are spoken first; the default is 50 and 0 omits a service from voice impact summaries. An optional `impact_label` supplies a short spoken service name without changing dashboard labels.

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
```

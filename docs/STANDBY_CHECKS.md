An endpoint configured with `standby = true` is allowed to be offline. Its actual probe result, retries and timestamps remain available, but an offline standby does not create its own endpoint-failure finding, user-impact claim or required-endpoint failure count. The dashboard identifies it as an expected offline standby.

For a primary/standby application, set `check_policy = "any"` on its topology service. A healthy path keeps the service available; all confirmed failed paths indicate unavailability. Unknown paths remain unknown when no path is healthy. Normal primary checks retain their existing failure alerts, and WireGuard health remains independently monitored.

```toml
[[url_checks]]
name = "Portal backup"
url = "http://10.0.0.3/health"
standby = true

[[topology_services]]
name = "Customer portal"
check_names = ["Portal primary", "Portal backup"]
check_policy = "any"
```

This policy describes the standby application endpoint only. It does not start or stop the application, change database replication, or suppress host and tunnel monitoring.

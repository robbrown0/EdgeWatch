# EdgeWatch 0.6.1 R7 Known Limitations

R7 remains a UAT candidate.

- Exact V3 installation and rollback on the Ubuntu 24.04 systemd host are pending.
- V2 is withdrawn because DNS parsing disabled connection intelligence after activation.
- V3 graceful SSE shutdown is code-tested but not yet confirmed under real systemd.
- Real routed IPv4 and IPv6, NAT and non-NAT, WireGuard or tunnel attribution, and traffic that bypasses EdgeWatch remain UAT gates.
- Real reverse-proxy correlation with overlapping clients remains pending.
- Real Docker, Podman, host-network, bridge, restart, and namespace-removal tests remain pending.
- Public DNS was unavailable in the build container. V3 passed real loopback UDP DNS and malformed-packet tests, but public resolver and configured endpoint behavior must be confirmed on the target host.
- The provider catalog is deterministic and extensible but does not imply trust, allowlisting, or a protection decision.
- External telemetry has a normalized `observed_network_flow` model, but production NetFlow, IPFIX, sFlow, mirror, and cloud-log adapters are future work unless separately configured.
- Processes on forwarded client devices remain unavailable without endpoint telemetry.
- Traffic that does not traverse EdgeWatch remains invisible unless an external telemetry source reports it.
- Container namespaces absent from the host socket and cgroup view may remain unknown.
- Helper capability reduction requires final real-host review. Broad capabilities must not be added to the main agent.
- Human UAT is intentionally not marked passed.

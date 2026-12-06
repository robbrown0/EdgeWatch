# Flow Origin Model

| Origin type | Meaning | Strong evidence | Required limitation |
|---|---|---|---|
| `local_process` | Process in the host namespace created the socket | Socket owner, inode or cookie, PID start time, cgroup | Unknown fields stay unknown if ownership races or permissions fail. |
| `forwarded_client` | Another device routed, tunneled, or NATed traffic through EdgeWatch | Conntrack original tuple, ingress and egress route, VPN peer | Never assign a local application process or claim the remote-device application. |
| `reverse_proxy_client` | Client reached a recognized local proxy listener | Inbound listener, proxy process and unit, client tuple | Upstream service location is not the client location. |
| `container_or_namespace` | Container or nonhost namespace originated traffic | Namespace, cgroup, container runtime and ID, bridge | Host and container flows remain separate. |
| `observed_network_flow` | External telemetry reported the flow | Explicit normalized adapter and source identifier | No endpoint process attribution unless endpoint telemetry supplied it. |
| `origin_unknown` | Flow is visible but origin cannot be proven | Partial socket or network evidence | Never invent origin or visibility. |

Confidence is `Confirmed`, `High`, `Medium`, `Low`, or `Unknown`. Evidence is an ordered list of nonsecret statements. Classification is per flow.

# Device Identity Model

## Sources and confidence

| Source | Typical confidence |
|---|---|
| Administrator alias | Confirmed |
| Cryptographically identified VPN peer | Confirmed or High |
| Stable lease plus matching MAC | High |
| Configured peer address and interface | High |
| DHCP hostname without stronger corroboration | Medium |
| Neighbor address or reverse DNS alone | Low |

R7 directly supports administrator aliases, configured peer aliases, source address, interface and route evidence, neighbor MAC evidence when visible, and container identity. The schema is extensible for DHCP, Tailscale, mDNS, firewall objects, and runtime inventories.

IPv4 and IPv6 addresses are normalized. Devices can have several observations and addresses. A name does not silently become confirmed. Address reuse is handled by evidence timestamps and administrator correction. Device identity is optional and never blocks flow collection.

Viewer users receive only the fields already allowed by the Viewer DTO. Alias changes and expanded diagnostics require Admin role.

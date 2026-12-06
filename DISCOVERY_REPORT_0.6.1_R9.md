# EdgeWatch 0.6.1 R9 Discovery Report

Inspection of the verified R7 baseline confirmed five production defects.

1. Conntrack collection code existed, but the installer neither installed nor prominently reported the missing userspace capability.
2. The default 100-row Connection Intelligence response exceeded the 196,608 byte admin client ceiling, causing the client to close while the helper was writing.
3. Architecture health incorrectly inferred collector and web availability from optional service rows.
4. Generic overlay replacement allowed `site.toml` to erase the base monitored service list.
5. Missing Caddy and oauth2-proxy service rows produced inaccurate public-path topology.

The R7 archive also contained duplicate admin socket client implementations, which created a drift risk. R9 centralizes that logic and introduces bounded keyset pagination.

The baseline package is a compact upgrade delta. The R9 package follows the same release form and requires an installed exact R7 baseline.

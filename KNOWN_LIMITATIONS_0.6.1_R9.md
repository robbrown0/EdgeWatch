# EdgeWatch 0.6.1 R9 Known Limitations

1. The supplied R7 artifact is a compact upgrade package, not a complete bare-host source bundle. R9 therefore remains an in-place R7-to-R9 upgrade package. A real clean-host installation could not be executed from this artifact alone in the build sandbox.
2. Real systemd socket activation, Caddy, oauth2-proxy, and browser execution cannot be reproduced inside the artifact build sandbox. Deterministic synthetic activation, rollback, API, source, and protocol tests are included, plus exact production-style commands for host acceptance.
3. Conntrack is an optional enrichment capability. EdgeWatch remains functional without it but cannot provide the same forwarded or routed flow visibility.
4. A cursor sequence intentionally excludes flows inserted after its first page. Refresh the first page to begin a new current sequence.
5. The 2 MiB admin response ceiling is defensive. Endpoints must remain paginated and should not treat the ceiling as a normal payload target.

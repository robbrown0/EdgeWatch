# EdgeWatch 0.6.1 R7 Real Test Evidence

## Evidence classification

Every result is labeled independently. Unit, Mocked, Simulated, Deterministic harness, Real process, Real network, Real routing, Real systemd, Real installation, Real rollback, Real browser, and Human UAT are not interchangeable.

## Verified baseline evidence

- R2 source archive SHA-256: `11a6f3f0aa49fe2b1e8a2ac6265c108d99a83486fcfec2a4b39da777dcac2fd4`
- R5 delta archive SHA-256: `f775046f01796a49f2a5799dae83fe55c003e45eb095ec5efc93cda3414b82fa`
- Installed R5 manifest: 1,336 entries
- Installed R5 manifest SHA-256: `88b75c68b2a08973304842bc4b42c258a4c30cb51ca7a9f8ca015b38110f05f5`
- Accepted production baseline variant: byte-exact verified SSE hotfix

## Unit and deterministic evidence

The V3 source tree executed 350 Python tests in 5.150 seconds with no failures under Python 3.13.5 and the exact locked dependencies. JavaScript syntax, shell syntax, Python compilation, schema, authorization, redaction, flow lifecycle, IPv4, IPv6, NAT, device, container, Viewer, Admin, and R5 regression contracts passed.

A real local UDP socket test sent a DNS query and received a compressed A response. The corrected parser returned `login.microsoftonline.com`, TTL 30, and the expected IPv4 address. A malformed wire label produced a bounded `DnsEvidenceError`. A forced resolver defect did not stop lifecycle collection.

## Real systemd and installation evidence from withdrawn V2

Host:

- Ubuntu 24.04.4 LTS
- Kernel 6.8.0-134-generic x86_64
- Real booted systemd
- Active finalized R5 baseline before activation

Observed during V2 activation:

- Attribution socket entered listening state.
- Agent restarted under the production unit.
- Web restarted under the production unit.
- Authenticated Viewer summary requests continued.
- Primary EdgeWatch samples continued.
- Connection intelligence failed every cycle in the DNS label decoder.
- Web shutdown reached the 15-second systemd timeout because active SSE connections remained open.

Classification:

- Real systemd: partial evidence, failed release gate
- Real installation: failed
- Real process shutdown: failed graceful-stop expectation
- Connection-intelligence functional gate: failed

V2 is withdrawn.

## V3 correction evidence

V3 contains:

- Strict ASCII and IDNA A-label decoding.
- Bounded malformed-packet errors.
- 60-second per-host DNS failure backoff.
- Defense-in-depth DNS isolation in the connection engine.
- A fresh post-agent-restart connection-intelligence installer gate.
- Five-second Uvicorn graceful shutdown timeout.

The fresh snapshot gate has a package test that begins with a valid but stale snapshot and proves the installer waits for the newly published post-restart result.

## Pending evidence

- Exact V3 staged validation under the installed Python 3.12 virtual environment
- Exact V3 real systemd activation
- Exact V3 graceful web restart with active SSE clients
- Exact V3 packaged rollback
- Real local-process attribution under production confinement
- Real forwarded routing, NAT, non-NAT, and VPN paths
- Real reverse proxy correlation
- Real container and namespace attribution
- Public DNS and configured identity endpoint correlation
- Authenticated browser acceptance through normal OAuth
- Human UAT

# EdgeWatch 0.6.1 R7 Test Report

## Artifact identity

- Target: EdgeWatch 0.6.1 R7
- Asset cache key: `0.6.1-r7`
- Final archive SHA-256: stored in the detached checksum companion
- Finalized R5 upgrade SHA-256: `f775046f01796a49f2a5799dae83fe55c003e45eb095ec5efc93cda3414b82fa`
- R2 source baseline SHA-256: `11a6f3f0aa49fe2b1e8a2ac6265c108d99a83486fcfec2a4b39da777dcac2fd4`
- Installed R5 manifest SHA-256: `88b75c68b2a08973304842bc4b42c258a4c30cb51ca7a9f8ca015b38110f05f5`

## Build environment

- Operating system: Debian GNU/Linux 13
- Kernel presented to container: Linux 4.4.0 x86_64
- PID 1: supervisord
- Python: 3.13.5
- Dependency set: exact `requirements.lock` versions
- Node.js: 22.16.0
- Chromium: 144.0.7559.96

## V3 results by category

| Category | Result | Evidence |
|---|---|---|
| Unit | Passed | 350 tests passed |
| Mocked | Passed | Helper, provider, API, failure-path, and authorization tests |
| Simulated | Passed previously | Package activation, rollback, unsupported baselines, and fault stages, not claimed as systemd evidence |
| Deterministic harness | Passed | Flow identity, conntrack, database, retention, UI, and malformed DNS tests |
| Real local network | Passed | Real UDP loopback DNS query and compressed A response |
| Real process | Passed previously in build environment | Local IPv4 and IPv6 socket lifecycle harness |
| Real routing | Not run for V3 | Requires privileged topology |
| Real systemd | V2 exposed failure; V3 pending | Ubuntu 24.04 host evidence below |
| Real installation | Failed for V2; V3 pending | DNS parser failure prevented connection intelligence |
| Real rollback | Must be reconfirmed before V3 | User was instructed to run packaged rollback |
| Real browser | Prior R7 static payload passed | V3 does not change Viewer static assets |
| Human UAT | Not run | User acceptance remains open |

## Real V2 production evidence

On July 17, 2026, the exact V2 package was activated on Ubuntu 24.04.4 LTS with kernel 6.8.0-134-generic and real systemd. The attribution socket listened, the agent started, the web service started, authenticated Viewer requests continued, and primary snapshots continued.

The connection-intelligence collector failed every cycle with Python 3.12 `UnicodeError: Unsupported error handling replace` in `edgewatch/dns_evidence.py`. This is a failed real installation gate because the release's central feature was not operating.

The same activation also showed the pre-existing SSE connection holding web shutdown until systemd issued SIGKILL at `TimeoutStopSec=15s`. V3 bounds Uvicorn graceful shutdown to five seconds. This correction still requires real systemd confirmation.

## V3 corrective tests

V3 adds tests proving:

- A real UDP loopback DNS request parses an ordinary ASCII question and compressed A answer.
- A malformed non-ASCII wire label becomes `DnsEvidenceError`, not `UnicodeError`.
- DNS failures are contained and retried no more than once per configured backoff interval.
- An unexpected DNS implementation defect does not stop flow lifecycle collection.
- Uvicorn graceful shutdown is configured below the systemd stop timeout.
- Installer runtime validation ignores a stale successful snapshot and waits for a fresh post-restart connection-intelligence result.

Public DNS was unavailable from the build container, so exact public-resolver behavior remains a production-host staged and installation test.

## Security status

Source, payload, and package scans reject traversal, links, special files, generated caches, secret-shaped changed content, arbitrary PID or procfs requests, unbounded helper input, command execution, unauthorized Admin access, and unsafe connection identifiers. The local unauthenticated HTTP boundary remains 401 or 403.

## Performance evidence retained from the unchanged V2 application payload

- 10,000 historical flows
- 1,000 active flows
- 21,000 collection samples
- Repeat 1,000-flow average: 0.4382 seconds
- Repeat 1,000-flow maximum: 0.5404 seconds
- Viewer 75-row preparation: 0.0764 seconds
- Admin 250-row query: 0.0160 seconds
- Test database: 48,889,856 bytes

## Open gates

Exact V3 staged validation on the installed R5 Python 3.12 environment, exact V3 systemd activation, fresh collector readiness, graceful web restart, packaged rollback, routed IPv4 and IPv6, NAT and non-NAT, VPN path, real reverse proxy, real containers, normal OAuth browser acceptance, security review, and human UAT.

## Conclusion

V3 is a corrected UAT candidate. It must not be described as production-ready until the open real-host gates pass.

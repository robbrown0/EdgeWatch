# EdgeWatch 0.6.1 R7 Threat Model

## Protected assets

OAuth and application secrets, cookies, authorization headers and codes, private configuration, production databases, process environment, process memory, command arguments, private overlays, device inventory, connection history, and administrative controls.

## Threats and controls

| Threat | Control |
|---|---|
| Arbitrary PID or procfs inspection | Helper request schema has no PID or path input. Only tuple, inode, and cookie selectors are accepted. |
| Forged flow selector | Strict protocol, address, port, inode, cookie, count, and size validation. Ambiguous tuple matches remain unknown. |
| PID reuse | Process start time is captured and participates in identity and validation. |
| Socket-close race | Returns `socket_closed`, `process_exited`, or `inode_not_found`; no arbitrary fallback. |
| Command injection | Fixed argument-vector `ss` invocation, no shell, fixed environment, bounded timeout. |
| Path traversal or symlink attack | Package manifests, regular-file checks, safe relative paths, atomic replacement, protected backup paths. |
| Excessive helper requests | Unix socket permissions, `MaxConnections`, systemd trigger limits, 256-selector cap, request and response byte limits. |
| Procfs secret leakage | No environment or memory access. No command-line collection. Response allowlist excludes arguments. |
| Log leakage | Errors are truncated and contain failure reason rather than request payload or secret-bearing metadata. |
| Unauthorized API use | Existing OAuth role enforcement remains. Viewer cannot access Admin diagnostics or alias mutation. Local unauthenticated access remains rejected. |
| Provider catalog tampering | Catalog state includes source, version, retrieval time, checksum, freshness, and status. Malformed replacement must not replace known-good data. |
| DNS ambiguity | TTL and expiration preserved; candidates remain plural; reverse DNS is nonauthoritative; provider-only match never becomes exact hostname. |
| Device spoofing | Identity source and confidence are explicit. Administrator aliases and cryptographic peers outrank weak names. |
| Flow-source spoofing | Telemetry source is explicit. Endpoint process attribution is not invented for external flow data. |
| Container metadata leakage | No environment or registry credential collection. Image and names are sanitized and bounded. |
| Database denial of service | Indexed bounded reads, busy timeout, bounded retention, nonfatal connection-intelligence failure. |

## Least privilege decision

The main agent is not granted new broad privileges. Ownership fallback is moved to a dedicated socket-activated helper. The helper has no writable application or configuration path, no arbitrary file-read API, and no general command API. Its candidate capability bound is `CAP_DAC_READ_SEARCH CAP_SYS_PTRACE` because cross-UID socket ownership can be hidden by kernel procfs policy. The real systemd acceptance gate must test removing `CAP_SYS_PTRACE`; the capability must not remain if it is not necessary on the supported production configuration.

## Redaction contract

Forbidden collection includes process environment, process memory, full command lines, OAuth client secrets, access or refresh tokens, authorization codes, cookies, authorization headers, query strings, request and response bodies, and TLS payloads. Flow observations are recursively scanned for sensitive key and value patterns before persistence.

## Residual risk

A root helper is still a privileged component. Kernel, procfs, and `ss` behavior varies across distributions. Device identity based only on address or neighbor data is spoofable. Reverse proxy correlation without a safe connection identifier is probabilistic. These limits are exposed in diagnostics and UAT rather than concealed.

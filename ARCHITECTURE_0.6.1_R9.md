# EdgeWatch 0.6.1 R9 Architecture Notes

R9 preserves the R7 application and infrastructure architecture. The release changes how several existing boundaries are made reliable.

## Privileged administration boundary

`edgewatch-web` remains unprivileged. It sends bounded JSON requests through `edgewatch-admin.socket` to a socket-activated root helper. R9 centralizes client framing and response parsing in `edgewatch.admin_client`.

- Request ceiling: 196,608 bytes
- Response ceiling: 2,097,152 bytes
- Default timeout: 12 seconds
- Message framing: one newline-terminated JSON object

The helper never accepts arbitrary shell commands. A disconnected client suppresses deferred post-actions because success could not be confirmed.

## Connection query model

Connection pages are sorted by:

1. active state descending
2. last observed time descending
3. immutable flow identifier descending

The cursor also records the maximum SQLite row identifier visible at the first page. Later inserts are excluded from that cursor sequence. SQL OFFSET is not used.

## Configuration overlay boundary

The site configuration remains an overlay on the base configuration. R9 adds field-specific additive semantics only for monitored services and expected hostnames. This prevents a site-specific service from erasing core monitored units while leaving all other overlay replacement behavior unchanged.

## Runtime topology evidence

- Collector health comes from snapshot freshness.
- Web health is directly supported by the successful Architecture response.
- Explicit active or inactive service records drive service nodes.
- Missing service evidence is unknown.
- oauth2-proxy is optional and is rendered only when present.

# Connection Intelligence Data Model

## API model

Model identifier: `edgewatch.connection.v1`.

Core fields include `flow_id`, `aggregate_id`, `origin_type`, origin confidence and evidence, address family, protocol, direction and evidence, local and remote address and port arrays, original and translated tuples, interfaces, VPN peer, VLAN, processes, process details, systemd units, containers, devices, active and historical counts, sample count, timestamps, duration, active flow details, provider, ASN, service family, activity classification, DNS evidence, infrastructure and client location, reputation, protection state, attribution failure, and telemetry source.

Optional fields are omitted or empty without breaking the Viewer. Legacy R5 fields are synthesized from normalized fields where practical. The original R5 peer model remains the fallback when no normalized lifecycle database is available.

## Tables

### `flows`

One row per stable flow lifecycle. Stores indexed projection columns plus sanitized `payload_json` for version-tolerant optional fields.

### `flow_events`

Compact `open`, material `update`, and `close` events. Unchanged samples do not create an event.

### `device_aliases`

Administrator-defined canonical name by normalized address, with family, actor, timestamps, and active history state.

### `dns_evidence`

Hostname and address evidence with family, TTL, resolution time, expiration, source, and status.

### `provider_catalog_state`

Catalog source, version, retrieved and expiration times, status, checksum, and bounded detail.

## Identity and aggregation

`flow_id` identifies a single lifecycle. `aggregate_id` groups related flows for concise Viewer cards. `connection_id` is a presentation-safe hash of `aggregate_id`. Distinct sockets and distinct source devices never collapse into one flow merely because they share a remote address.

## Retention

Retention is bounded from 1 to 365 days. Closed flows older than the configured window are deleted. Lifecycle events are retained at least 30 days. Expired DNS evidence is cleaned after a grace period. Active flow rows are not pruned.

## R9 query pagination

Administration queries use keyset pagination with a 25-row default and 50-row maximum. Ordering is active state, last-observed timestamp, and flow identifier, all descending. The opaque cursor binds the sequence to the original filters and active-only flag and freezes the maximum SQLite row identifier visible on the first page.

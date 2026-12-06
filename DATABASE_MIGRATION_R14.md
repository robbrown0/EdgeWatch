# EdgeWatch 0.5.9 R14 Database Migration Notes

## Database

`/var/lib/edgewatch/control/reputation.db`

## Schema version

R14 records schema version 14 in `reputation_metadata`.

## Additive objects

- `reputation_metadata`
- `reputation_processing_events`
- `reputation_runtime_state`
- Activity, provider, verdict, eligibility, checked time, and processing cursor indexes

The provider result table is rebuilt only when older NOT NULL constraints prevent an honest unknown value. Existing rows are copied transactionally.

## Local backfill

The migration reads existing `details_json`, normalizes supported AbuseIPDB and GreyNoise fields, and rebuilds aggregate records. It does not call any external provider. A normalization marker prevents the full backfill from running during normal five-second polling.

The migration preserves observations, first and last seen values, first and last observed values, counts, cache expiration, provider query accounting, credentials, configuration, provenance, security relevance, and enforcement eligibility.

Legacy records without observation provenance remain `unknown_context` and not enforcement eligible. Outbound dependencies remain `outbound_dependency` and not enforcement eligible.

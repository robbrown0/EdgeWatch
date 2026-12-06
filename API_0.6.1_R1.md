# EdgeWatch 0.6.1 R1 Viewer API

All Viewer routes require authenticated EdgeWatch.Viewer or EdgeWatch.Admin identity.

- `GET /api/v1/viewer/summary` returns bounded connection summaries, counts, Edge Protection, Recent Protection Activity, priority, and display metadata.
- `GET /api/v1/viewer/connections/{connection_id}` returns one Viewer-safe detail object resolved through an opaque connection identifier, not a raw row identifier.
- `GET /api/v1/viewer/protection/activity` returns bounded cursor-paginated significant activity.

The API uses the current local snapshot and cached local SQLite evidence. It performs no provider calls. SQL values are parameterized, page sizes are bounded, and responses contain no credentials, provider JSON, raw request data, cookies, tokens, authorization headers, or mutating action links.

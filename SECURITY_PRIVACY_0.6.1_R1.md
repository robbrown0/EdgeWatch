# EdgeWatch 0.6.1 R1 security and privacy

Viewer data is serialized from an explicit allowlist. Sanitization removes credential-bearing URLs, query strings, headers, cookies, tokens, secrets, raw bodies, provider details, and private database identifiers.

The browser never receives administrator objects or raw provider JSON. Viewer authorization is checked server-side. Administrator actions continue to require EdgeWatch.Admin. Detail identifiers are resolved through the Viewer repository, page sizes are bounded, filter values are parameterized, and existing CSRF protection for mutating operations is preserved.

Viewer requests never call external providers. Reputation information comes from locally cached evidence. Provider health is reduced to Healthy, Partially available, Unavailable, or Disabled without exposing quota, keys, or sensitive errors.

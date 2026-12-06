# Security and Privacy Notes

No provider credentials, authorization headers, cookies, Plex tokens, raw request secrets, or unredacted query strings are stored in Intelligent Blocking tables.  Provider-specific details_json is not exposed through Intelligent Blocking APIs.

All configuration changes use existing administrator authorization, CSRF action headers, origin checks, bounded JSON bodies, enumerated values, parameterized SQL, and audit records.  The synchronous path reads cached aggregate reputation only and never calls an external provider.

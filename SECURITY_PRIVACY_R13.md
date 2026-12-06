# EdgeWatch 0.5.9 R13 Security and Privacy Notes

R13 stores only the observation context needed to explain why an IP entered reputation processing. It can store direction, addresses, ports, protocol, service, process, hostname, sanitized request classification, response status, protection correlation, and a bounded details object.

R13 does not persist authorization headers, cookies, API keys, Plex tokens, query-string values, passwords, request or response bodies, raw credentials, secret-bearing URLs, or sensitive application payloads. Request paths are sanitized and query strings are removed before persistence.

Credentials remain in the existing secrets configuration and are masked in Administration. Provider responses are normalized for deterministic logic while provider-specific nonsecret details may remain in `details_json`.

Unsupported address families do not consume provider quota, create retry traffic, increment error counts, or generate failure notifications.

The R13 installer creates a pre-migration archive containing configuration, secrets, and all EdgeWatch SQLite databases. It is owned by root with mode `0600`, but it is not encrypted. Treat it as credential-bearing recovery material. Keep it under `/var/backups/edgewatch` with restricted access or move it to protected encrypted backup storage. Never publish or attach it to support requests.

The normal R13 backup helper includes all EdgeWatch SQLite databases. Secrets remain opt-in for routine backups through `--include-secrets`. The installer safety archive is different: it always includes secrets because exact R12 credential restoration is part of the upgrade rollback contract.

# EdgeWatch 0.5.9 R14 Security and Sanitization Notes

- Reputation APIs require the existing administrator role.
- Manual refresh retains the existing same-origin and action-header mutation boundary.
- IP values and filter values are validated.
- SQL values are parameterized and filter names map to fixed SQL columns.
- Page sizes and cursor reads are bounded.
- Provider credentials are never returned to the browser.
- Provider details are allowlisted rather than blindly serializing `details_json`.
- Authorization headers, cookies, passwords, API keys, Plex tokens, request bodies, response bodies, session IDs, and credential-bearing query strings are not stored.
- Caddy paths are normalized and query strings are removed before storage.
- Provider requests use fixed provider endpoints and validated public IP addresses, preventing arbitrary URL requests and SSRF.
- Reputation code has no protection storage, firewall, nftables, shell command, or automatic blocking dependency.

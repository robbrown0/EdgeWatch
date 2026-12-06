# Classification Confidence Model

## Separate concepts

Network provider or ASN, infrastructure provider, service family, likely activity, exact hostname, exact operation, security reputation, and protection decision are independent fields.

## Levels

- Confirmed: direct configured or authoritative evidence uniquely establishes the claim.
- High: several independent strong signals agree.
- Medium: one strong or several moderate signals support the claim.
- Low: weak heuristic evidence only.
- Unknown: evidence is absent, expired, ambiguous, or contradictory.

## Deterministic rules

A known service port can label HTTPS, SSH, DNS, or another configured service. A provider prefix or ASN can identify infrastructure but cannot establish an exact hostname or operation. A configured hostname DNS answer can add a current candidate while its TTL is valid. Shared addresses remain ambiguous. Proxy process plus current identity endpoint evidence can produce `Likely OAuth or OIDC authentication traffic`; it cannot claim token exchange, token refresh, UserInfo, JWKS, or Graph access without direct nonsecret evidence.

Known providers are not trusted automatically and do not change reputation or protection actions.

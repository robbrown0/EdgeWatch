# Intelligent Blocking Design

The pipeline is local observation, protection classification, policy evaluation, cached provider-neutral reputation, local history, unified decision, safety checks, enforcement, and audit.

Local evidence remains dominant.  Reputation contribution is capped at 30 points in policy v1.  Errors, disabled providers, rate limits, not-applicable results, missing results, and stale results contribute zero.  Hosting, VPN, Tor, cloud, CDN, and data-center classifications alone do not contribute malicious risk.

A reputation-assisted block requires qualifying local suspicious or malicious activity and inbound-client enforcement eligibility.  Legacy, unknown-context, manual-query, outbound-dependency, and contextless results are ineligible.

Decisions are written before firewall enforcement whenever practical.  Enforcement result is updated to failed if the privileged action fails.

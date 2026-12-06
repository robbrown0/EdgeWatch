# EdgeWatch 0.5.9 R14 Reputation Provider Guide

## AbuseIPDB

R14 maps abuse confidence score, total reports, distinct reporters, country code, usage type, ISP, domain, Tor state, whitelist state, and last report time where supplied.

Central policy thresholds are defined once in `edgewatch/reputation_r14.py`:

- 80 or higher with qualifying report evidence: malicious
- 40 through 79: suspicious
- 1 through 39: informational
- 0: clean, meaning no material reported abuse evidence

Usage types that clearly identify hosting, data center, transit, cloud, or content delivery infrastructure set hosting context. Confidence remains unknown when the provider does not supply a defensible independent confidence measure.

## GreyNoise Community

- Malicious classification: malicious signal and risk 95
- Benign classification or trusted RIOT service: informational and known service where appropriate
- Noise with unknown classification: suspicious under the documented R14 policy
- Not found: unknown with no malicious or suspicious signal
- IPv6: not applicable with no request, quota use, query ledger row, or error implication

## Interpretation

Provider error, not found, disabled, rate limited, and not applicable states do not count as clean evidence and cannot improve the aggregate score. Provider disagreement is preserved in the aggregate explanation.

# Risk and Duration Model

Policy version: `edgewatch-intelligent-blocking-v1`.

Local risk is the dominant score.  Reputation contributes 0, 12, 22, or 30 points depending on usable suspicious, single-provider malicious, or corroborated malicious evidence.  The configured cap cannot exceed 30.

Approved duration buckets are 5 minutes, 15 minutes, 1 hour, 6 hours, 24 hours, 3 days, 7 days, and optionally 30 days.  Seven days is the default maximum.  Thirty days requires an explicit advanced setting.  No automatic permanent block is possible.

Duration begins with the existing policy duration, then may increase for malicious provider corroboration and repeat local offenses.  Stale or failed provider evidence has zero duration influence.  Clean evidence never shortens a deterministic block.

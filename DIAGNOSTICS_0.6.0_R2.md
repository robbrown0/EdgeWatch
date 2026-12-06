# Diagnostics Guide

Validate health, version, and revision with `/healthz`.  Inspect `intelligent_config` to prove Shadow is the default.  Inspect `intelligent_decisions` for recommendations, actual actions, reason codes, duration factors, and enforcement results.

A reputation-only test must show `recommended_action=observe` or `actual_action=none` unless qualifying local evidence is present.  Legacy, outbound, unknown-context, and manual-query records must show enforcement eligibility false.

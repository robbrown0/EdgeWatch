# EdgeWatch 0.5.9 R14 Administration Guide

Open Administration and select Reputation Providers.

## Configuration

Configure provider enablement, credentials, local daily limits, cache duration, queue behavior, and retention. Stored credentials remain masked and are never returned by reputation status, activity, detail, health, or diagnostics APIs.

## Live Activity

Live Activity polls every five seconds using an event cursor. Use Pause live polling, Resume live polling, Refresh now, and Auto-scroll as needed. Repeated observations are grouped by address, provenance, direction, service, hostname, normalized request class, processing outcome, and time window.

Select an IP address to view local observations, external evidence, aggregate EdgeWatch interpretation, eligibility metadata, provider disagreements, errors, recent observations, and the processing timeline.

## Provider Health

Provider Health displays provider enablement, credential configuration state, supported address families, requests today, local limits, successful results, cache hits, not-found results, not-applicable results, errors, rate limits, cache age, queue state, database size, retention, cleanup state, schema version, and the observe-only safety state.

# EdgeWatch 0.5.6 release notes

## Release intent

EdgeWatch 0.5.6 improves the Public Connection investigation view and connects conservative HTTP request-pattern assessments to the existing Security Posture workflow.

## Connection investigation

* Fixes long Host and Identity values escaping their cards.
* Keeps Connections, Direction, Activity, Host, Identity, and Risk Impact as responsive cards.
* Replaces the long Identity card sentence with Confirmed, Observed, or Unknown.
* Adds a Connection Assessment section that explains likely intent, confidence, risk impact, evidence, source IP, request method and path, HTTP status, host, and first and last seen times.
* Keeps the wording conservative. A pattern match does not claim that exploitation or compromise succeeded.

## Security posture

* Displays muted-item count beside active findings and visibility notices.
* Adds recent, bounded HTTP threat-pattern findings to the existing risk score.
* Caps the total HTTP pattern contribution at 22 points and only scores activity observed within the last 15 minutes.
* Uses stable category fingerprints so findings can use the existing acknowledge and mute controls.

## Detection boundary

The classifier uses only sanitized Caddy context already retained by EdgeWatch: path, method, status, configured activity kind, and User-Agent. It does not inspect or store query strings, request bodies, cookies, authorization values, or packet payloads. It is not an IDS, SIEM, EDR, malware scanner, or exploit verifier.

## Upgrade scope

This package upgrades an installed EdgeWatch 0.5.5 release. It is not a fresh-install distribution. Existing configuration, site overlay, secrets, history database, GeoIP data, Caddy configuration, and map archive are preserved.

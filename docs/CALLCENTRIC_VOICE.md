# Callcentric voice alerts

EdgeWatch maintains a registered SIP extension through an existing Callcentric account. The supervised SIP endpoint runs inside the existing web service's lifecycle, refreshes registration automatically and reconnects with bounded backoff. No PBX service, cloud voice provider, inbound webhook, or browser SIP registration is required. EdgeWatch owns the incident policy, credentials, call history and process lifecycle.

## Setup

On Ubuntu 24.04, install the optional runtime with `sudo bash scripts/install-voice-runtime.sh`. This installs `baresip-core` and `espeak-ng`; it does not create a calling service or enable alerts.

Open **Administration → Callcentric voice alerts**:

1. Enter the full SIP username for a dedicated Callcentric extension. Use its extension SIP password, rather than the account portal password. Keep your existing phones on their own extensions.
2. Enter the destination in international format, such as `+12025550123`. Outbound calling must be enabled and funded on the Callcentric account.
3. Save with automatic calling off. The SIP extension connects and stays registered. Use **Check registration** to repeat the handshake without placing a call or consuming the telephone-call allowance. Then press **Call my saved number** to verify audio and keypad operation. Google Voice screening, voicemail, and any existing forwarding should be checked in this live test.
4. Enable automatic calling and save when the test succeeds. Defaults are critical findings only, a 120-second delay, three attempts per incident, five minutes between attempts, and ten total attempts per rolling 24 hours.

Configure outbound caller ID on the Callcentric extension. Save that caller number in the receiving phone's contacts as “EdgeWatch — Server Alerts”.

## Policy and delivery

The input is the current, fresh EdgeWatch finding snapshot. The existing collector's health-probe retries happen before this escalation delay. High/critical severity selection is independent of ntfy, so voice works while push notifications are disabled. Existing ntfy configuration is preserved.

SIP registration is independent of automatic alert calling. Saving valid SIP credentials connects the extension even while automatic calls are off. Removing the SIP credentials disconnects it. Registration is renewed by the SIP client, and loss of the client or provider connection causes a bounded reconnect attempt. Incoming calls are rejected; this extension is for outbound EdgeWatch alerts. The panel shows the current connection state and provides a separate registration check.

The optional professional voice uses local Piper neural synthesis with a public-domain LJ Speech voice dataset. Alert details remain on the VPS. Run `scripts/install-professional-voice.sh` from a writable checkout as your normal user; it builds an isolated runtime before copying it into `/opt/edgewatch/voice-runtime` and installs a pinned model under `/opt/edgewatch/voice-models`. The panel includes an administrator-only voice preview. The standard local voice remains a delivery fallback if the optional neural runtime fails. The helper uses a single CPU inference thread to limit interference with monitoring.

Press **1** to acknowledge the finding using EdgeWatch's existing control database. Press **9** to postpone further voice attempts for 15 minutes, subject to the remaining per-incident and daily allowances. A snooze does not mute push notifications. Simply answering, reaching voicemail, or completing a call never acknowledges an incident. Test calls do not acknowledge real findings.

Recovery cancels pending calls and an in-progress call is stopped when the next cancellation check observes recovery. Acknowledging in the dashboard, disabling voice, changing saved settings, a stale snapshot, or service shutdown also cancels an automatic call. A recurrence after confirmed recovery creates a fresh incident allowance. Resuming an acknowledged finding restarts its voice delay.

Calls are serialized. A call attempt is recorded before dialing, including failures and interrupted processes. The attempt and rolling 24-hour limits survive restarts. A recovered worker delays interrupted jobs before retrying; SIP has no provider-wide idempotency key, so this is bounded retry behavior rather than an exactly-once delivery guarantee. A busy/no-answer call uses the same retry policy as other unacknowledged attempts. There is a minimum one-minute gap between attempts globally. Snapshot freshness, active incident state and acknowledgement are rechecked during a call.

## Storage and access

Private settings are stored in `control/callcentric/settings.json` under the configured data directory, with mode 0600 inside a mode-0700 directory. They remain separate from the main site and secrets serializers. An empty password field preserves the saved password; the explicit removal control clears it. APIs never return the stored SIP password. Temporary SIP accounts files are private and removed at call completion or worker recovery. Raw SIP output is discarded to prevent credentials appearing in logs.

Only `EdgeWatch.Admin` may access the voice settings, history, registration check, preview and test endpoints. Mutations retain the dashboard's origin, action-header and body-size checks. The SIP process's control socket listens only on localhost. SIP signaling and RTP use Callcentric's normal UDP paths; deployment does not open firewall ports or change Entra/Caddy authentication. The web service requires `AF_NETLINK` for unprivileged local interface discovery; without it, the SIP runtime cannot select its network address. This grants no network-administration capability. Only the expected SIP/media sockets of `/usr/bin/baresip`, running as `edgewatch` inside `edgewatch-web.service`, are recognized as managed listeners; unrelated processes on those ports retain the normal exposure checks.

The worker runs inside the existing web service lifespan, uses a process lease and a separate SQLite store, and never blocks the telemetry collector or changes Plex/Arrify session handling. It requires fresh snapshots and cannot report total VPS failure while the VPS is offline; that requires an independent external watchdog.

## Verification and rollback

`python -m unittest tests.test_voice tests.test_voice_sip tests.test_voice_listener -v` checks escalation policy and real local SIP/RTP/DTMF interoperability. The SIP test uses a loopback peer, verifies spoken G.711 audio, acknowledgement/snooze, persistence of the client between operations and automatic registration renewal without an INVITE. It never connects to Callcentric. The native test is skipped when optional runtime packages are absent. `python tests/browser_voice.py` requires Playwright and tests the setup flow on mobile and desktop with browser-only fixtures.

To stop calling immediately, turn automatic calling off and save. A deployment rollback restores the web module and index, removes the newly introduced voice assets/modules, and restarts only the web service. Keep the private voice settings and database for audit unless deliberately removing the feature. Removing the optional OS runtime alone does not affect the collector or existing integrations.


Recorded conversational prompts may be installed read-only under `/opt/edgewatch/voice-prompts`. Each mono PCM16 WAV is named with the SHA-256 hash of the exact spoken message plus `.wav`. The server selects recordings by exact message, never by caller-controlled paths or URLs, and falls back to local neural or standard speech when a recording is absent or invalid. Common tunnel alerts and the test-call message can therefore use a natural recorded voice with no speech-service network dependency during an incident. Administrator preview plays the test recording when available. Short host identifiers such as `unr01` are spoken as “U, N, R, zero, one”; dashboard labels and incident identifiers are unchanged.

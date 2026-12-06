# EdgeWatch 0.6.1 R1 Viewer authorization

EdgeWatch.Viewer and EdgeWatch.Admin may read EdgeWatch Connections, selected connection details, Edge Protection, Recent Protection Activity, sanitized reputation summaries, sanitized Intelligent Blocking interpretation, current block state, and display-state metadata.

Only EdgeWatch.Admin may use existing APIs for mode, kill switch, block, allow, provider, policy, credential, quota, and diagnostic actions. Authorization is enforced in the web API and privileged helper, not only by hiding buttons.

Viewer routes return dedicated response contracts. They exclude credentials, provider keys, Plex tokens, cookies, authorization headers, raw query strings, raw bodies, raw provider JSON, `details_json`, private database identifiers, and internal helper secrets.

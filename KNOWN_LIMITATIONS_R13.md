# EdgeWatch 0.5.9 R13 Known Limitations

* R13 is observe-only. Enforcement eligibility is future-use metadata and never activates blocking.
* Snapshot direction is conservative and depends on available listener, service, process, Caddy, Plex, and protection context. Ambiguous connections remain unknown and ineligible.
* Legacy R12 records cannot be assigned historical direction and remain contextless.
* Provider results remain dependent on provider availability, account limits, and returned data quality.
* External provider calls are not required by the automated release suite. Deterministic mocked tests validate capability, quota, cache, failure, and scoring behavior.
* R13 does not add reputation widgets to the main dashboard.
* R13 does not add AI, machine learning, cross-node intelligence, dynamic blocking, or trust learning.

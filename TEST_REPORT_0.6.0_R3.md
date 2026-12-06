# EdgeWatch 0.6.0 R3 Test Report

## Results

- Package, patcher, clone, manifest, archive, and installer contract tests: 18 passed.
- Complete application regression suite: 282 passed.
- Total unique Python tests: 300 passed.
- Desktop and mobile browser acceptance for Admin and Viewer: passed.
- R14 to R3 activation simulation: passed in 32.3 seconds.
- Forced post-migration rollback to R14: passed in 23.8 seconds.
- Python compilation, JavaScript parsing, shell parsing, systemd unit verification, privacy scans, enforcement-isolation scans, and unsafe-shell scans: passed.

## Live Activity bounded-response regression

The regression creates 75 distinct activity groups whose persisted observation details each contain approximately 40 KB of deliberately oversized nested content. It then requests 200 groups.

Measured result:

- Returned groups: 50.
- `has_more`: true.
- Serialized helper response: 60,952 bytes.
- Privileged helper ceiling: 196,608 bytes.
- Remaining headroom: 135,656 bytes.
- Development-host query time: 3.224 ms.

Every event in the grouped polling response was verified to omit `details`. Selected-IP detail and timeline APIs continue to expose sanitized investigation evidence.

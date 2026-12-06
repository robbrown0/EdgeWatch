# EdgeWatch 0.6.1 R2 release notes

EdgeWatch 0.6.1 R2 is a rendering-stability revision built on finalized 0.6.1 R1.

It prevents the legacy dashboard and geographic map from painting before the selected Viewer experience is ready, stabilizes the visual stage and connection header dimensions, preserves selected map mode, and uses observer-driven updates to reduce layout movement during refresh.

Release identity:

- version: 0.6.1
- revision: R2
- build: 0.6.1 R2
- asset cache key: 0.6.1-r2

The installer only accepts active EdgeWatch 0.6.1 R1 and creates a new immutable `0.6.1-r2-*` release.

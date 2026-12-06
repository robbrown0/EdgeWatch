# Baseline Provenance for EdgeWatch 0.6.1 R7

## Authoritative inputs

- R2 development baseline: `edgewatch-0.6.1-r2-chatgpt-baseline-20260716T155615Z.tar.gz`
- R2 SHA-256: `11a6f3f0aa49fe2b1e8a2ac6265c108d99a83486fcfec2a4b39da777dcac2fd4`
- R5 delta: `edgewatch-0.6.1-upgrade-r5.tar.gz`
- R5 SHA-256: `f775046f01796a49f2a5799dae83fe55c003e45eb095ec5efc93cda3414b82fa`

The external checksum files matched both archives. Archive traversal, links, device files, ownership, set-ID, permissions, package manifests, and payload manifests were checked.

The R2 development manifest verified 259 entries. The R5 installer logic cloned the installed R2 release and applied all 24 R5 payload entries. Development reconstruction produced a 270-entry source tree. The finalized production R5 release separately carries a 1,336-entry installed manifest with SHA-256 `88b75c68b2a08973304842bc4b42c258a4c30cb51ca7a9f8ca015b38110f05f5`. R7 verifies that exact installed manifest and does not require development-only provenance files in `/opt/edgewatch/releases`.

- VERSION: `0.6.1`
- REVISION: `R5`
- build: `0.6.1 R5`
- asset cache key: `0.6.1-r5`

That reconstructed R5 tree is the sole source baseline for R7. No live production source, remembered snippet, private overlay, secret, database, or offline map archive was used to create R7.

## Supported finalized R5 baseline variants

The installer accepts either the untouched finalized R5 `edgewatch/web.py` hash
`9a7a423c5863e5bcfc762eaf89d9924442423a1ae371c795a0767d8dc077d887` or the
byte-exact verified SSE indentation hotfix hash
`fd6e96e8232d19ce0725fdd9b0b29970866fe126aff7f57051a851cb1dedaeff`.
The installed R5 manifest must retain the canonical hash, every other manifest
entry must verify exactly, and all unknown `web.py` variants are refused.

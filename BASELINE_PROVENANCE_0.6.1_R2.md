# EdgeWatch 0.6.1 R2 Baseline Provenance

## Authoritative build input

R5 was built only from the uploaded compact development baseline:

```text
edgewatch-0.6.1-r2-chatgpt-baseline-20260716T155615Z.tar.gz
SHA-256: 11a6f3f0aa49fe2b1e8a2ac6265c108d99a83486fcfec2a4b39da777dcac2fd4
```

The matching external checksum file was verified before extraction.

## Verified identity

The extracted baseline reported:

```text
VERSION: 0.6.1
REVISION: R2
build: 0.6.1 R2
asset_cache_key: 0.6.1-r2
```

The compact `MANIFEST.sha256` was verified for all 259 included files. The retained `FULL_R2_BASELINE_MANIFEST.sha256` contains 1,324 entries from the canonical full R2 release, including 1,067 omitted offline map assets.

The R2 source also contained the required `EdgeWatchViewerDashboardOwnsConnections` ownership marker.

## Compact-baseline boundary

The compact development archive intentionally omitted `edgewatch/static/maps/` and did not include a virtual environment, runtime database, private site configuration, or secrets. No omitted map asset was modified or packaged in R5.

The R5 upgrade installer requires the active server release to identify exactly as finalized 0.6.1 R2, verifies its release manifest, and separately verifies the authoritative R2 hashes for every pre-existing file replaced by the R5 payload.

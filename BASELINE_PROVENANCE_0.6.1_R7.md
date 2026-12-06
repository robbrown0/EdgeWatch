# EdgeWatch 0.6.1 R7 Baseline Provenance

R9 was built only from the supplied finalized R7 production upgrade package.

## Supplied artifacts

- Archive: `edgewatch-0.6.1-upgrade-r7-production-v3.tar(1).gz`
- Checksum file: `edgewatch-0.6.1-upgrade-r7-production-v3.tar.gz(1).sha256`
- Expected SHA256: `4cec67048016144de3f4e278d346189605263247ee24a0cd12e44609531d1872`
- Computed SHA256: `4cec67048016144de3f4e278d346189605263247ee24a0cd12e44609531d1872`
- Verification result: exact match

The R7 package is a compact in-place upgrade package. Its canonical installed-tree manifest was reconstructed from the authoritative R5 installed manifest plus the verified R7 payload.

- Canonical R7 installed manifest entries: 1,364
- Canonical R7 installed manifest SHA256: `9c444f78af09eefe4948701150917b6a4bd0cb15450fa1e17aac925f04f23f57`

No R6, R5, or earlier source package was used as the R9 development baseline. Earlier installed-manifest information contained inside the verified R7 package was used only to reconstruct and validate the exact installed R7 tree expected by the upgrade installer.

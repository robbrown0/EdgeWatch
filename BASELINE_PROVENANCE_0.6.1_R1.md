# EdgeWatch 0.6.1 R1 baseline provenance

## Uploaded source

The sole source baseline was the uploaded archive:

```text
edgewatch-0.6.0-upgrade-r6.tar(1).gz
```

Computed SHA-256:

```text
f573fa386b24ed38510be293d996c8eb2845d70da8634138e7a7a21c5b4a0b0a
```

The computed value matched the uploaded checksum file exactly.

## Patched R6 verification

Before R1 development, the extracted source was inspected and verified to contain both live R6 build-card hotfix markers:

```text
enhancements-0.5.9-r14.js?v=0.6.0-r6
EdgeWatch 0.6.0 R6
```

The unmodified R6 application regression suite completed with 285 passing tests. The extracted source was then committed as the immutable development baseline with Git commit `33f9366` before R1 changes were applied.

## Release enforcement

The R1 patcher and installer support only `0.6.0:R6`. They reject R5 and earlier revisions and independently verify both hotfix markers before creating or activating R1.

The exact sanitized patched R6 source is retained under `tests/fixtures/base060r6` for upgrade, cache-transition, and rollback simulation.

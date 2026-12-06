# Existing EdgeWatch deployments

The `0.6.1 R9` full-install archive is for **new servers only**. Its installer intentionally refuses an existing current release, managed unit, or data directory. It does not replay the historical compact-delta upgrade chain against an unknown deployment.

The reconciled public source contains the deployed R9 application and subsequent deployed dashboard/integration fixes. Publishing it does not modify an already running server.

Historical R9 delta qualification was specific to an exact finalized R7 baseline and its recognized hotfix variants; see `INSTALL_0.6.1_R9.md` and `RELEASE_NOTES_0.6.1_R9.md` for that provenance. Those instructions do not make an arbitrary older build compatible, and the old delta is not included in this full-install release.

Before planning a migration, identify the exact active build, back up configuration, secrets, all SQLite databases using their backup APIs, and the local map archive, and test restoration in isolation. Preserve the running deployment until a version-specific upgrade has been qualified. Never remove production data merely to pass a fresh-install check.

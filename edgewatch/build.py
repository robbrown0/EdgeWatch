"""Authoritative EdgeWatch release identity.

All runtime, frontend, installer, manifest, and diagnostic identity is derived from
this module. Static assets use the build-derived cache key so a cached browser
session receives new references after every release revision.
"""

from __future__ import annotations

VERSION = "0.6.1"
REVISION = "R9"
BUILD = f"{VERSION} {REVISION}"
ASSET_CACHE_KEY = f"{VERSION}-{REVISION}".lower()


def as_dict() -> dict[str, str]:
    return {
        "version": VERSION,
        "revision": REVISION,
        "build": BUILD,
        "asset_cache_key": ASSET_CACHE_KEY,
    }


METADATA = as_dict()

#!/usr/bin/env python3
"""Generate and validate release identity from edgewatch.build."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from edgewatch.build import ASSET_CACHE_KEY, BUILD, REVISION, VERSION


def render_metadata() -> str:
    return json.dumps(
        {
            "version": VERSION,
            "revision": REVISION,
            "build": BUILD,
            "asset_cache_key": ASSET_CACHE_KEY,
        },
        indent=2,
        sort_keys=True,
    ) + "\n"


def expected(root: Path) -> dict[Path, str]:
    pyproject = root / "pyproject.toml"
    pyproject_text = pyproject.read_text(encoding="utf-8")
    pyproject_text, count = re.subn(
        r'(?m)^(version\s*=\s*)"[^"]+"$',
        rf'\1"{VERSION}"',
        pyproject_text,
        count=1,
    )
    if count != 1:
        raise RuntimeError("pyproject project version could not be located")
    return {
        root / "VERSION": VERSION + "\n",
        root / "REVISION": REVISION + "\n",
        root / "BUILD_METADATA.json": render_metadata(),
        pyproject: pyproject_text,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    mismatches: list[str] = []
    for path, content in expected(args.root).items():
        if args.check:
            if not path.is_file() or path.read_text(encoding="utf-8") != content:
                mismatches.append(str(path))
        else:
            path.write_text(content, encoding="utf-8")
    if mismatches:
        raise SystemExit("Build metadata is out of sync: " + ", ".join(mismatches))
    print(f"EdgeWatch {BUILD} metadata {'validated' if args.check else 'generated'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

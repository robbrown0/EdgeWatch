#!/usr/bin/env python3
"""Build a complete deterministic source/install archive without host state."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import subprocess
import tarfile
from pathlib import Path

from edgewatch.build import ASSET_CACHE_KEY, as_dict

DIRECTORIES = {'.github', 'deploy', 'docs', 'edgewatch', 'licenses', 'scripts', 'tests'}
EXCLUDED = {'.git', 'venv', '.venv', '__pycache__', '.pytest_cache'}
EXCLUDED_SUFFIXES = {'.pyc', '.db', '.sqlite', '.sqlite3', '.log', '.pmtiles'}


def build(root: Path, output: Path) -> Path:
    output.mkdir(parents=True, exist_ok=True)
    files = []
    for path in sorted(root.rglob('*')):
        relative = path.relative_to(root)
        if EXCLUDED.intersection(relative.parts) or path.is_symlink() or not path.is_file():
            continue
        if path.suffix in EXCLUDED_SUFFIXES or path.name.endswith(('-wal', '-shm')):
            continue
        if len(relative.parts) == 1:
            if path.suffix not in {'.md', '.toml', '.lock', '.json'} and path.name not in {'LICENSE', 'VERSION', 'REVISION', '.gitignore', 'MAP_ASSET_REFERENCE.txt'}:
                continue
            if path.name in {'MANIFEST.sha256', 'FILE_MANIFEST.sha256', 'secrets.toml', 'site.toml'}:
                continue
        elif relative.parts[0] not in DIRECTORIES:
            continue
        files.append((relative.as_posix(), path.read_bytes(), path.stat().st_mode & 0o111 != 0))
    manifest = ''.join(f'{hashlib.sha256(data).hexdigest()}  {name}\n' for name, data, _ in files).encode()
    files.append(('MANIFEST.sha256', manifest, False))
    archive = output / f'edgewatch-{ASSET_CACHE_KEY}-install.tar.gz'
    # A stable epoch makes the same source byte-for-byte reproducible.
    try:
        epoch = int(subprocess.check_output(['git', '-C', str(root), 'show', '-s', '--format=%ct', 'HEAD'], text=True, stderr=subprocess.DEVNULL).strip())
    except (OSError, ValueError, subprocess.CalledProcessError):
        epoch = 0
    with archive.open('wb') as raw, gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=0) as compressed, tarfile.open(fileobj=compressed, mode='w|') as tar:
        for name, data, executable in files:
            info = tarfile.TarInfo(f'edgewatch-{ASSET_CACHE_KEY}/{name}')
            info.size, info.mtime, info.mode = len(data), epoch, 0o755 if executable else 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = 'root'
            tar.addfile(info, io.BytesIO(data))
    checksum = hashlib.sha256(archive.read_bytes()).hexdigest()
    archive.with_suffix(archive.suffix + '.sha256').write_text(f'{checksum}  {archive.name}\n')
    import json
    (output / 'release.json').write_text(json.dumps({**as_dict(), 'package': archive.name, 'sha256': checksum, 'installation': 'fresh-server', 'platforms': ['Ubuntu 22.04', 'Ubuntu 24.04']}, indent=2) + '\n')
    return archive


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    print(build(Path(__file__).resolve().parents[1], args.output.resolve()))


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""Read-only acceptance of a locally installed build and its collector."""
from __future__ import annotations

import argparse
import json
import subprocess
import time
import urllib.error
import urllib.request

from edgewatch.build import as_dict
from edgewatch.config import load_config


def verify(config_path: str) -> None:
    config = load_config(config_path)
    host = f'[{config.bind_host}]' if ':' in config.bind_host else config.bind_host
    base = f'http://{host}:{config.bind_port}'

    def get(path: str, headers: dict[str, str] | None = None) -> dict:
        request = urllib.request.Request(base + path, headers=headers or {})
        with urllib.request.urlopen(request, timeout=3) as response:
            return json.loads(response.read(2_097_152))

    health = get('/healthz')
    if health.get('status') != 'ok' or any(health.get(k) != v for k, v in as_dict().items()):
        raise RuntimeError('Dashboard build identity or collector freshness mismatch')
    snapshot = json.loads(config.snapshot_path.read_text())
    if time.time() - config.snapshot_path.stat().st_mtime > config.sample_interval_seconds * 5:
        raise RuntimeError('Collector snapshot is stale')
    intelligence = snapshot.get('network', {}).get('connection_intelligence', {})
    if intelligence.get('model_version') != 'edgewatch.connection.v1' or intelligence.get('collection_ok') is not True:
        raise RuntimeError('Fresh successful connection intelligence is required')
    for role in ('EdgeWatch.Viewer', 'EdgeWatch.Admin'):
        identity = get('/api/v1/identity', {'X-Auth-Request-Email': 'install-check@example.invalid', 'X-Auth-Request-Groups': role})
        if identity.get('role') != role:
            raise RuntimeError('Role acceptance failed')
    for headers in ({}, {'X-Auth-Request-Email': 'install-check@example.invalid', 'X-Auth-Request-Groups': 'Default Access'}):
        try:
            get('/api/v1/identity', headers)
        except urllib.error.HTTPError as exc:
            if exc.code not in (401, 403):
                raise
        else:
            raise RuntimeError('Unauthorized identity was accepted')
    with urllib.request.urlopen('http://127.0.0.1:8766/healthz', timeout=3) as response:
        if response.status != 200:
            raise RuntimeError('User-roster health check failed')
    for unit in ('edgewatch-agent', 'edgewatch-web', 'edgewatch-monitor-users', 'edgewatch-admin.socket', 'edgewatch-attribution.socket'):
        subprocess.run(['systemctl', 'is-active', '--quiet', unit], check=True, timeout=5)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', default='/etc/edgewatch/config.toml')
    parser.add_argument('--quiet', action='store_true')
    args = parser.parse_args()
    try:
        verify(args.config)
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        if not args.quiet:
            print(f'Installation acceptance failed: {exc}')
        return 1
    if not args.quiet:
        print('Build, collector, connection intelligence, roles and service checks passed.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

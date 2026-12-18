from __future__ import annotations

import importlib.util
import json
import os
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from fastapi import FastAPI

from edgewatch.arrify import Playback, number
from edgewatch.release_monitor import read_snapshot, register
from tests import test_web_controls
from tests.test_web_controls import asgi_request


class OptionalIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def test_disabled_defaults_make_no_network_requests(self):
        with patch.dict(os.environ, {}, clear=True), patch('edgewatch.release_monitor.http.client.HTTPConnection') as connect:
            self.assertEqual(json.loads(read_snapshot())['releases'], [])
            source = Playback.configured()
            with patch.object(source, 'poll') as poll:
                async with source.lifespan(None):
                    self.assertEqual(source.snapshot(), {'status': 'unconfigured', 'sessions': [],
                                                 'alexa_activity': [], 'alexa_activity_supported': None,
                                                 'poll_after_seconds': 5})
                poll.assert_not_called()
            connect.assert_not_called()

    def test_release_monitor_uses_explicit_relay_configuration(self):
        packet = b'{"updated":1,"error":null,"releases":[]}'
        connection = Mock()
        connection.getresponse.return_value.status = 200
        connection.getresponse.return_value.read.return_value = packet
        with patch.dict(os.environ, {'EDGEWATCH_RELEASE_RELAY_HOST': 'relay.example.invalid', 'EDGEWATCH_RELEASE_RELAY_PORT': '8795'}, clear=True), patch('edgewatch.release_monitor.http.client.HTTPConnection', return_value=connection) as connect:
            self.assertEqual(read_snapshot(), packet)
            connect.assert_called_once_with('relay.example.invalid', 8795, timeout=6, source_address=None)
            connection.close.assert_called_once()
        for body in (b'[]', b'{"releases":[]}', b'x' * (4 * 1024 * 1024 + 1)):
            connection.getresponse.return_value.read.return_value = body
            with patch.dict(os.environ, {'EDGEWATCH_RELEASE_RELAY_HOST': 'relay.example.invalid'}, clear=True), patch('edgewatch.release_monitor.http.client.HTTPConnection', return_value=connection), self.assertRaises(ValueError):
                read_snapshot()

    async def test_release_monitor_caches_success_and_bounds_errors(self):
        app = FastAPI()
        register(app)
        endpoint = next(route.endpoint for route in app.routes if route.path == '/api/v1/releases')
        packet = b'{"updated":1,"error":null,"releases":[]}'
        clock = Mock(return_value=100)
        with patch('edgewatch.release_monitor.read_snapshot', return_value=packet) as fetch, patch('edgewatch.release_monitor.monotonic', clock):
            self.assertEqual((await endpoint()).status_code, 200)
            self.assertEqual((await endpoint()).body, packet)
            self.assertEqual(fetch.call_count, 1)
            clock.return_value = 161
            fetch.side_effect = TimeoutError()
            self.assertEqual((await endpoint()).status_code, 504)
            clock.return_value = 172
            fetch.side_effect = ValueError()
            self.assertEqual((await endpoint()).status_code, 502)

    async def test_optional_integration_routes_require_authenticated_role(self):
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {}, clear=True):
            app = test_web_controls.WebControlTests().make_app(Path(folder))
            for path in ('/api/v1/arrify/now-playing', '/api/v1/releases', '/releases'):
                status, _, _ = await asgi_request(app, 'GET', path, headers={'host': 'localhost'})
                self.assertEqual(status, 401)
                status, _, _ = await asgi_request(app, 'GET', path, headers={'host': 'localhost', 'x-auth-request-email': 'viewer@example.invalid', 'x-auth-request-groups': 'EdgeWatch.Viewer'})
                self.assertEqual(status, 200)

    def test_huge_upstream_number_is_a_bounded_validation_error(self):
        with self.assertRaises(ValueError):
            number(10 ** 1000)


class FullPackageTests(unittest.TestCase):
    def test_package_excludes_runtime_state_and_includes_manifest_and_installer(self):
        script = Path(__file__).resolve().parents[1] / 'scripts/package-release.py'
        spec = importlib.util.spec_from_file_location('package_release', script)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / 'source'
            (root / 'edgewatch').mkdir(parents=True)
            (root / 'scripts').mkdir()
            (root / 'edgewatch/serve.py').write_text('pass\n')
            (root / 'MAP_ASSET_REFERENCE.txt').write_text('Optional map guidance\n')
            (root / 'scripts/install.sh').write_text('#!/bin/bash\ntrue\n')
            (root / 'edgewatch/session.db').write_text('private')
            (root / '.env').write_text('private')
            (root / 'secrets.toml').write_text('private')
            (root / 'edgewatch/map.pmtiles').write_text('large')
            archive = module.build(root, Path(folder) / 'output')
            with tarfile.open(archive) as tar:
                names = [member.name for member in tar.getmembers()]
                self.assertTrue(any(name.endswith('/scripts/install.sh') for name in names))
                self.assertTrue(any(name.endswith('/MANIFEST.sha256') for name in names))
                self.assertTrue(any(name.endswith('/MAP_ASSET_REFERENCE.txt') for name in names))
                self.assertFalse(any(name.endswith(('.db', '.env', 'secrets.toml', '.pmtiles')) for name in names))

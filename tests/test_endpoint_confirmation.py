import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import Mock

from edgewatch.collector import _safe_url_check
from edgewatch.config import AppConfig, TopologyService, URLCheck, load_config
from edgewatch.endpoint_checks import EndpointChecks
from edgewatch.operations import build_operations
from tests import test_operations
from tests.test_operations import base_snapshot


class EndpointConfirmationTests(unittest.TestCase):
    def setUp(self):
        self.now = 100.0
        self.check = URLCheck('Plex public', 'https://plex.example/identity', failure_retries=3, retry_delay_seconds=2)
        self.checks = EndpointChecks(clock=lambda: self.now, wall_clock=lambda: self.now)

    def result(self, ok, status=200):
        return {'name': self.check.name, 'url': self.check.url, 'ok': ok, 'status': status, 'detail': 'fixture'}

    def test_initial_failure_requires_initial_attempt_and_three_retries(self):
        probe = Mock(return_value=self.result(False, 502))
        for attempt in range(1, 5):
            row = self.checks.collect([self.check], 30, probe)[0]
            self.assertEqual(row['failure_attempts'], attempt)
            self.assertEqual(row['pending'], attempt < 4)
            self.assertIs(row['ok'], None if attempt < 4 else False)
            self.now += 2
        self.assertEqual(probe.call_count, 4)
        self.assertEqual(row['next_check_in_seconds'], 30)

    def test_transient_failure_keeps_confirmed_health_then_success_resets_retries(self):
        probe = Mock(return_value=self.result(True))
        self.assertTrue(self.checks.collect([self.check], 30, probe)[0]['ok'])
        self.now += 30
        probe.return_value = self.result(False, 503)
        for _ in range(3):
            row = self.checks.collect([self.check], 30, probe)[0]
            self.assertIs(row['ok'], True)
            self.assertTrue(row['pending'])
            self.now += 2
        probe.return_value = self.result(True)
        row = self.checks.collect([self.check], 30, probe)[0]
        self.assertEqual(row['failure_attempts'], 0)
        self.assertFalse(row['pending'])
        self.now += 30
        probe.return_value = self.result(False, 502)
        self.assertEqual(self.checks.collect([self.check], 30, probe)[0]['failure_attempts'], 1)

    def test_confirmed_outage_recovers_on_next_success_and_checks_do_not_repeat_before_due(self):
        probe = Mock(return_value=self.result(False, 502))
        for _ in range(4):
            row = self.checks.collect([self.check], 30, probe)[0]
            self.now += 2
        self.assertIs(row['ok'], False)
        calls = probe.call_count
        self.checks.collect([self.check], 30, probe)
        self.assertEqual(probe.call_count, calls)
        self.now += 30
        probe.return_value = self.result(True)
        self.assertIs(self.checks.collect([self.check], 30, probe)[0]['ok'], True)

    def test_each_alias_has_independent_confirmation_and_interval_is_capped(self):
        other = URLCheck('Other Plex alias', 'https://other.example/identity', failure_retries=3)
        probe = Mock(side_effect=lambda check: self.result(check == other, 200 if check == other else 502))
        rows = self.checks.collect([self.check, other], 900, probe)
        self.assertIsNone(rows[0]['ok'])
        self.assertIs(rows[1]['ok'], True)
        self.assertEqual(rows[1]['next_check_in_seconds'], 300)
        self.now += 2
        self.checks.collect([self.check, other], 900, probe)
        self.assertEqual(probe.call_count, 3)

    def test_confirmation_controls_both_overall_and_service_operational_impact(self):
        config = AppConfig(topology_services=(TopologyService('Plex', check_names=('Plex public', 'Other alias'), path='edge'),))
        with tempfile.TemporaryDirectory() as folder:
            static = test_operations.OperationsTests().make_static(Path(folder))
            for ok, pending, expected, impact in [(True, True, 'healthy', 'none'), (None, True, 'unknown', 'none'), (False, False, 'unavailable', 'confirmed')]:
                snapshot = base_snapshot()
                row = dict(self.result(ok, 502), pending=pending, failure_attempts=1 if pending else 4, required_attempts=4)
                snapshot['url_checks'] = [row, {'name': 'Other alias', 'ok': True, 'status': 200}]
                operations = build_operations(snapshot, config, static)
                self.assertEqual(operations['overall']['status'], expected)
                self.assertEqual(operations['user_impact']['level'], impact)
                dependency = next(r for r in operations['checks'] if r['id']=='dependency-plex')
                self.assertEqual(dependency['affects_users'], ok is False)

    def test_config_loads_strict_plex_policy(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)/'config.toml'
            p.write_text('''[[url_checks]]
name = "Plex public"
url = "https://plex.example/identity"
expected_status_min = 200
expected_status_max = 200
failure_retries = 3
retry_delay_seconds = 2
follow_redirects = false
response_contains = "machineIdentifier="
''')
            check = load_config(p).url_checks[0]
        self.assertEqual(check.failure_retries, 3)
        self.assertEqual(check.retry_delay_seconds, 2)
        self.assertFalse(check.follow_redirects)
        self.assertEqual(check.response_contains, 'machineIdentifier=')


class ProbeHTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                status = {'/redirect': 302, '/failure': 502}.get(self.path, 200)
                self.send_response(status)
                if self.path == '/redirect':
                    self.send_header('Location', '/identity')
                self.end_headers()
                self.wfile.write(b'<MediaContainer machineIdentifier="fixture"/>' if self.path == '/identity' else b'<html>Login</html>')
            def log_message(self, *args): pass
        cls.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        cls.worker = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.worker.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.worker.join()
        cls.server.server_close()

    def test_requires_200_and_plex_body_without_following_redirect(self):
        for path, expected in [('/identity', True), ('/failure', False), ('/redirect', False), ('/login', False)]:
            check = URLCheck('Plex', f'http://127.0.0.1:{self.server.server_port}{path}', expected_status_min=200, expected_status_max=200, follow_redirects=False, response_contains='machineIdentifier=')
            result = _safe_url_check(check)
            self.assertIs(result['ok'], expected, (path, result))
            if path == '/redirect':
                self.assertEqual(result['status'], 302)

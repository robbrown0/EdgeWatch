from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from edgewatch.collector import Collector
from edgewatch.config import AppConfig, TopologyService, URLCheck, load_config
from edgewatch.endpoint_checks import EndpointChecks
from edgewatch.operations import build_operations
from edgewatch.voice_impact import service_impact
from tests import test_config_and_risk as risk_fixtures
from tests import test_operations as operations_fixtures


class StandbyTests(unittest.TestCase):
    def test_standby_configuration_is_explicit_and_typed(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'config.toml'
            text = '''[[url_checks]]
name = "Backup"
url = "http://10.0.0.3/health"
standby = true
[[topology_services]]
name = "Portal"
check_names = ["Primary", "Backup"]
check_policy = "any"
'''
            path.write_text(text)
            config = load_config(path)
            self.assertTrue(config.url_checks[0].standby)
            self.assertEqual(config.topology_services[0].check_policy, 'any')
            path.write_text(text.replace('standby = true', 'standby = "false"'))
            with self.assertRaises(ValueError):
                load_config(path)
            path.write_text(text.replace('check_policy = "any"', 'check_policy = "invalid"'))
            with self.assertRaises(ValueError):
                load_config(path)

    def test_standby_probe_preserves_actual_failure_and_confirmation(self):
        check = URLCheck('Backup', 'http://10.0.0.3/health', standby=True)
        observed = EndpointChecks().collect([check], 30, Mock(return_value={'name': 'Backup', 'ok': False, 'status': 'failed'}))[0]
        self.assertIs(observed['ok'], False)
        self.assertTrue(observed['standby'])
        self.assertEqual(observed['failure_attempts'], 1)

    def test_expected_standby_does_not_score_but_primary_failure_still_does(self):
        collector = Collector(AppConfig(), geoip_resolver=risk_fixtures.FakeGeoIP())
        inputs = risk_fixtures.ConfigAndRiskTests.clean_inputs()
        inputs['urls'] = [{'name': 'Primary', 'ok': True}, {'name': 'Backup', 'ok': False, 'standby': True}]
        posture = collector._risk_and_insights(**inputs)
        self.assertEqual(posture['risk_score'], 0)
        inputs['urls'][0]['ok'] = False
        findings = collector._risk_and_insights(**inputs)['insights']
        self.assertEqual({x['fingerprint'] for x in findings}, {'url-Primary'})

    def test_primary_up_standby_down_is_healthy_but_both_down_has_user_impact(self):
        config = AppConfig(topology_services=(TopologyService('Portal', check_names=('Primary', 'Backup'), check_policy='any'),))
        with tempfile.TemporaryDirectory() as folder:
            static = operations_fixtures.OperationsTests().make_static(Path(folder))
            cases = [(True, False, 'healthy', 'healthy'), (True, None, 'healthy', 'healthy'),
                     (False, False, 'unavailable', 'unavailable'), (False, True, 'healthy', 'unavailable'),
                     (False, None, 'unknown', 'unavailable')]
            for primary, backup, portal_status, expected in cases:
                s = operations_fixtures.base_snapshot()
                s['url_checks'] = [{'name': 'Primary', 'ok': primary}, {'name': 'Backup', 'ok': backup, 'standby': True}]
                operations = build_operations(s, config, static)
                portal = next(x for x in operations['checks'] if x['id'] == 'dependency-portal')
                self.assertEqual(portal['status'], portal_status)
                # Primary failure remains a real endpoint incident even if failover serves users.
                self.assertEqual(operations['overall']['status'], expected)
                s['topology'] = {'services': [{'name': 'Portal', 'check_names': ['Primary', 'Backup']}]}
                names, state = service_impact({'category': 'Other'}, s)
                self.assertEqual(names, ['Portal'] if primary is False and backup is False else [])
                self.assertEqual(state, portal_status)

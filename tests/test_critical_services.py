from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from edgewatch.collector import Collector
from edgewatch.config import AppConfig, TopologyService, load_config
from edgewatch.voice import VoiceManager
from edgewatch.voice_impact import critical_service_findings
from tests import test_config_and_risk as risk_fixtures
from tests import test_voice as voice_fixtures


def outage_snapshot():
    return {'generated_epoch': 10000,
            'wireguard': [{'name': 'PodFlix', 'online': True, 'allowed_ips': ['10.66.66.2/32']}],
            'topology': {'services': [{'name': 'PodFlix', 'peer_name': 'PodFlix',
                                      'impact_label': 'PodFlix Plex', 'critical_when_unavailable': True,
                                      'check_names': ['PodFlix public', 'PodFlix via Central']}]},
            'url_checks': [{'name': name, 'ok': False, 'status': 502, 'pending': False,
                            'last_checked_epoch': 10000, 'failure_attempts': 4, 'required_attempts': 4}
                           for name in ['PodFlix public', 'PodFlix via Central']]}


class CriticalServiceTests(unittest.TestCase):
    def test_opt_in_is_explicit_and_strictly_typed(self):
        self.assertFalse(TopologyService('Existing service').critical_when_unavailable)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'config.toml'
            text = '[[topology_services]]\nname = "Plex"\ncritical_when_unavailable = true\n'
            path.write_text(text)
            self.assertTrue(load_config(path).topology_services[0].critical_when_unavailable)
            for value in ('"false"', '1', '[]'):
                path.write_text(text.replace('= true', '= ' + value))
                with self.assertRaises(ValueError):
                    load_config(path)

    def test_running_tunnel_does_not_hide_confirmed_application_outage(self):
        s = outage_snapshot()
        before = copy.deepcopy(s)
        config = AppConfig(topology_services=(TopologyService('PodFlix', peer_name='PodFlix',
                           check_names=('PodFlix public', 'PodFlix via Central'),
                           impact_label='PodFlix Plex', critical_when_unavailable=True),))
        inputs = risk_fixtures.ConfigAndRiskTests.clean_inputs()
        inputs.update(urls=s['url_checks'], wireguard=s['wireguard'], generated_epoch=10000)
        posture = Collector(config, geoip_resolver=risk_fixtures.FakeGeoIP())._risk_and_insights(**inputs)
        s['posture'] = posture
        eligible = VoiceManager.eligible(s, {'minimum_severity': 'critical'})
        self.assertEqual(list(eligible), ['service-unavailable:PodFlix'])
        self.assertEqual(eligible['service-unavailable:PodFlix']['title'], 'Service unavailable: PodFlix Plex')
        self.assertEqual(eligible['service-unavailable:PodFlix']['root_cause_fingerprints'], [])
        del s['posture']
        self.assertEqual(s, before)

    def test_healthy_unknown_stale_pending_and_incomplete_confirmation_do_not_escalate(self):
        for update in ({'ok': True}, {'ok': None}, {'pending': True}, {'failure_attempts': 3},
                       {'last_checked_epoch': 9000}, {'failure_attempts': 'bad'}):
            with self.subTest(update=update):
                s = outage_snapshot()
                s['url_checks'][0].update(update)
                self.assertEqual(critical_service_findings(s), [])
        s = outage_snapshot()
        s['url_checks'] = []  # Telemetry failure alone is insufficient.
        self.assertEqual(critical_service_findings(s), [])
        s = outage_snapshot()
        s['topology']['services'][0]['critical_when_unavailable'] = False
        self.assertEqual(critical_service_findings(s), [])

    def test_primary_up_and_expected_standby_down_never_escalates(self):
        s = outage_snapshot()
        s['topology']['services'][0].update(name='Portal', check_policy='any',
                                          check_names=['Primary', 'Backup'])
        s['url_checks'][0].update(name='Primary', ok=True)
        s['url_checks'][1].update(name='Backup', standby=True)
        self.assertEqual(critical_service_findings(s), [])
        s['url_checks'][0]['ok'] = False
        self.assertEqual(len(critical_service_findings(s)), 1)
        s['url_checks'][1]['ok'] = True
        self.assertEqual(critical_service_findings(s), [])

    def test_tunnel_root_cause_gets_one_call_and_service_remains_visible(self):
        s = outage_snapshot()
        s['wireguard'][0]['online'] = False
        service = critical_service_findings(s)[0]
        self.assertEqual(service['root_cause_fingerprints'], ['wg-PodFlix'])
        root = {'fingerprint': 'wg-PodFlix', 'category': 'Tunnel', 'severity': 'critical'}
        s['posture'] = {'insights': [root, service]}
        self.assertEqual(list(VoiceManager.eligible(s, {'minimum_severity': 'critical'})), ['wg-PodFlix'])
        self.assertEqual(len(s['posture']['insights']), 2)
        s['posture']['insights'] = [service]  # Tunnel recovered, application still down.
        self.assertEqual(list(VoiceManager.eligible(s, {'minimum_severity': 'critical'})),
                         ['service-unavailable:PodFlix'])

    def test_confirmed_outage_calls_after_delay_and_recovery_cancels_retry(self):
        # Reuse the isolated fake-clock, database and dialer harness, never the provider.
        harness = voice_fixtures.VoiceTests()
        harness.setUp()
        try:
            s = outage_snapshot()
            s['posture'] = {'insights': critical_service_findings(s)}
            harness.configure()
            with patch.object(harness.manager, 'snapshot', return_value=s):
                harness.manager.tick()
                harness.dialer.assert_not_called()
                harness.clock.return_value += 119
                harness.manager.tick()
                harness.dialer.assert_not_called()
                harness.clock.return_value += 2
                harness.manager.tick()
                harness.dialer.assert_called_once()
                self.assertIn('Service unavailable: PodFlix Plex', harness.dialer.call_args.args[1])
                s['url_checks'][0]['ok'] = True
                s['posture']['insights'] = critical_service_findings(s)
                harness.clock.return_value += 301
                harness.manager.tick()
                harness.dialer.assert_called_once()
                with harness.manager.connect() as db:
                    self.assertEqual(db.execute('SELECT state FROM incidents').fetchone()[0], 'resolved')
        finally:
            harness.doCleanups()

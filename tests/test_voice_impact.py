from __future__ import annotations

import copy
import unittest

from edgewatch.voice import alert_message
from edgewatch.voice_impact import impact_sentences, service_impact

JOB = {'title': 'WireGuard peer offline: PodFlix', 'category': 'Tunnel', 'severity': 'critical'}


def impact_snapshot():
    services = [
        {'name': name, 'check_names': [name], 'impact_priority': priority}
        for name, priority in [('Portal', 100), ('Plex', 90), ('Arrify', 80), ('Requests', 60), ('Demo', 0)]
    ]
    return {'generated_epoch': 10000,
            'wireguard': [{'name': 'PodFlix', 'allowed_ips': ['10.66.66.2/32'], 'online': False},
                          {'name': 'unr01', 'allowed_ips': ['10.66.66.3/32'], 'online': False}],
            'topology': {'services': services, 'proxy_routes': [['portal.example.com', '10.66.66.2', '80'],
                                                             ['portal.example.com', '10.66.66.3', '80']]},
            'url_checks': [{'name': name, 'url': 'https://portal.example.com/health' if name == 'Portal' else 'http://10.66.66.2/health',
                            'ok': False, 'pending': False, 'failure_attempts': 4, 'required_attempts': 4,
                            'last_checked_epoch': 10000} for name in ['Portal', 'Plex', 'Arrify', 'Requests', 'Demo']]}


class VoiceImpactTests(unittest.TestCase):
    def test_prioritizes_three_confirmed_failures_from_topology(self):
        s = impact_snapshot()
        before = copy.deepcopy(s)
        self.assertEqual(service_impact(JOB, s), (['Portal', 'Plex', 'Arrify'], 'unavailable'))
        message = alert_message(JOB, s)
        self.assertIn('Portal is unavailable. Plex is unavailable. Arrify is unavailable.', message)
        self.assertNotIn('Requests', message)
        self.assertNotIn('Demo', message)
        self.assertEqual(before, s)

    def test_working_alternate_path_prevents_false_application_outage(self):
        s = impact_snapshot()
        s['topology']['services'][0]['check_names'].append('Portal alternate')
        s['url_checks'].append({'name': 'Portal alternate', 'url': 'https://portal.example.com/health', 'ok': True})
        self.assertNotIn('Portal', service_impact(JOB, s)[0])
        unr = {**JOB, 'title': 'WireGuard peer offline: unr01'}
        self.assertEqual(service_impact(unr, s), ([], 'healthy'))
        self.assertIn('high impact services are still reachable', alert_message(unr, s))
        self.assertIn('U, N, R, zero, one', alert_message(unr, s))

    def test_unknown_stale_pending_or_unconfirmed_checks_do_not_claim_unavailability(self):
        for updates in ({'pending': True}, {'failure_attempts': 2}, {'last_checked_epoch': 9000},
                        {'failure_attempts': 'bad'}, {'ok': None}):
            with self.subTest(updates=updates):
                s = impact_snapshot()
                for check in s['url_checks']:
                    check.update(updates)
                self.assertEqual(service_impact(JOB, s), ([], 'unknown'))
                self.assertEqual(impact_sentences(JOB, s), ['Service impact is still being checked.'])
        s = impact_snapshot()
        s['url_checks'] = []
        self.assertEqual(service_impact(JOB, s), ([], 'unknown'))

    def test_explicit_peer_mapping_and_labels_and_recovery(self):
        s = impact_snapshot()
        s['topology']['services'] = [{'name': 'Music', 'impact_label': 'Arrify music', 'peer_name': 'PodFlix',
                                      'check_names': ['Arrify'], 'impact_priority': 100}]
        self.assertEqual(service_impact(JOB, s)[0], ['Arrify music'])
        s['url_checks'][2]['ok'] = True
        self.assertEqual(service_impact(JOB, s), ([], 'healthy'))
        s['topology']['services'][0]['peer_name'] = 'Other peer'
        self.assertEqual(service_impact(JOB, s), ([], 'unknown'))

    def test_future_timestamp_within_current_collection_cycle_is_valid(self):
        s = impact_snapshot()
        for check in s['url_checks']:
            check['last_checked_epoch'] += 0.9
        self.assertEqual(service_impact(JOB, s)[1], 'unavailable')

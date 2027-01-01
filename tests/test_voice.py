from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from edgewatch.control import ControlStorage
from edgewatch.voice import VoiceManager, VoiceSettingsChange, alert_message
from edgewatch.web import create_app
from tests.test_web_controls import asgi_request


class VoiceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(dir=Path.cwd(), prefix='.voice-test-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.clock = Mock(return_value=10000)
        self.config = SimpleNamespace(data_dir=self.root, snapshot_path=self.root / 'snapshot.json', sample_interval_seconds=3)
        self.control = ControlStorage(self.root / 'control.db')
        self.control.initialize()
        self.dialer = Mock(return_value='not_answered')
        self.dep = patch('edgewatch.voice.dependencies', return_value={'sip_client': True, 'speech': True, 'sip_modules': True})
        self.dep.start()
        self.addCleanup(self.dep.stop)
        self.manager = VoiceManager(self.config, self.control, self.dialer, self.clock)
        self.insight = {'fingerprint': 'plex-down', 'title': 'Plex HTTPS checks failed', 'category': 'Availability', 'severity': 'critical'}
        self.snapshot([self.insight])

    def snapshot(self, insights, age=0):
        self.config.snapshot_path.write_text(json.dumps({'generated_at': datetime.fromtimestamp(self.clock() - age, timezone.utc).isoformat(),
                                                       'posture': {'insights': insights}}))

    def configure(self, **extra):
        return self.manager.save(VoiceSettingsChange(username='17770000000101', password='test-only-password',
                                 destination='+12025550123', enabled=True, **extra), 'admin@example.invalid')

    def advance(self, seconds, insights=None):
        self.clock.return_value += seconds
        self.snapshot([self.insight] if insights is None else insights)
        self.manager.tick()

    def test_disabled_default_and_secrets_never_in_status(self):
        self.manager.tick()
        self.dialer.assert_not_called()
        self.configure()
        status = self.manager.status()
        self.assertNotIn('test-only-password', json.dumps(status))
        self.assertNotIn('password', status['settings'])
        self.assertTrue(status['password_configured'])
        self.assertEqual(self.manager.settings_path.stat().st_mode & 0o777, 0o600)

    def test_tunnel_call_names_the_condition_and_impact(self):
        self.insight = {'fingerprint': 'wg-unraid', 'title': 'WireGuard peer offline: Unraid',
                        'category': 'Tunnel', 'severity': 'critical'}
        self.snapshot([self.insight])
        self.configure()
        self.manager.tick()
        self.advance(121)
        message = self.dialer.call_args.args[1]
        self.assertIn('critical alert', message)
        self.assertIn('WireGuard connection to Unraid is down', message)
        self.assertIn('Service impact is still being checked', message)
        self.assertIn('Press one', message)
        self.assertIn('press nine', message)

    def test_other_conditions_keep_their_specific_alert_title(self):
        message = alert_message(self.insight)
        self.assertIn('Plex HTTPS checks failed', message)
        self.assertIn('critical alert', message)

    def test_retry_refreshes_service_impact_from_the_current_topology_snapshot(self):
        from tests.test_voice_impact import JOB, impact_snapshot
        self.insight = {**JOB, 'fingerprint': 'wg-PodFlix'}
        snapshot = impact_snapshot()
        snapshot['posture'] = {'insights': [self.insight]}
        self.configure()
        with patch.object(self.manager, 'snapshot', return_value=snapshot):
            self.manager.tick()
            self.clock.return_value += 121
            self.manager.tick()
            self.assertIn('Portal is unavailable.', self.dialer.call_args.args[1])
            for check in snapshot['url_checks']:
                check['ok'] = True
                check['failure_attempts'] = 0
            self.clock.return_value += 301
            self.manager.tick()
            message = self.dialer.call_args.args[1]
            self.assertNotIn('is unavailable', message)
            self.assertIn('services are still reachable', message)

    def test_short_host_identifiers_are_spelled_without_changing_dashboard_labels(self):
        job = {'title': 'WireGuard peer offline: unr01', 'category': 'Tunnel', 'severity': 'critical'}
        self.assertIn('U, N, R, zero, one', alert_message(job))
        self.assertEqual(job['title'], 'WireGuard peer offline: unr01')
        for name in ('PodFlix', 'Media Server'):
            self.assertIn(name, alert_message({**job, 'title': 'WireGuard peer offline: ' + name}))

    def test_validation_keeps_password_and_rejects_dial_string_injection(self):
        self.configure()
        self.manager.save(VoiceSettingsChange(username='17770000000101', destination='+12025550123'), 'admin')
        self.assertEqual(self.manager.settings()['password'], 'test-only-password')
        for fields in ({'username': 'other'}, {'destination': 'sip:evil@example.com'}, {'password': 'bad\naccount'},
                       {'password': 'bad";auth_user=other'}):
            with self.assertRaises(ValueError):
                self.manager.save(VoiceSettingsChange(**fields), 'admin')
        with self.assertRaises(ValueError):
            self.manager.save(VoiceSettingsChange(enabled=True, clear_password=True), 'admin')

    def test_delay_then_acknowledges_existing_dashboard_finding(self):
        self.configure()
        self.manager.tick()
        self.advance(119)
        self.dialer.assert_not_called()
        self.dialer.return_value = 'acknowledged'
        self.advance(2)
        self.dialer.assert_called_once()
        self.assertTrue(self.control.controls()['plex-down']['active'])
        self.advance(1000)
        self.dialer.assert_called_once()

    def test_unknown_answer_and_voicemail_retry_limit_survives_restart(self):
        self.configure(max_attempts=2, retry_seconds=60)
        self.manager.tick()
        self.advance(121)
        self.dialer.return_value = 'unacknowledged'
        self.manager = VoiceManager(self.config, self.control, self.dialer, self.clock)
        self.advance(61)
        self.advance(1000)
        self.assertEqual(self.dialer.call_count, 2)
        self.assertNotIn('plex-down', self.control.controls())

    def test_snooze_pauses_voice_for_fifteen_minutes(self):
        self.configure()
        self.dialer.return_value = 'snoozed'
        self.manager.tick()
        self.advance(121)
        self.advance(899)
        self.assertEqual(self.dialer.call_count, 1)
        self.advance(2)
        self.assertEqual(self.dialer.call_count, 2)
        self.assertNotIn('plex-down', self.control.controls())

    def test_recovery_and_recurrence_reset_incident_delay(self):
        self.configure()
        self.manager.tick()
        self.advance(100, [])
        self.advance(1000)
        self.dialer.assert_not_called()
        self.advance(121)
        self.dialer.assert_called_once()

    def test_stale_or_malformed_snapshot_cannot_trigger_a_call(self):
        self.configure()
        self.manager.tick()
        self.clock.return_value += 121
        self.manager.tick()
        self.config.snapshot_path.write_text('{}')
        self.manager.tick()
        self.dialer.assert_not_called()

    def test_recovery_while_calling_cancels_acknowledgement(self):
        self.configure()
        self.manager.tick()
        def recover(_settings, _message, keep_going, _root):
            self.snapshot([])
            self.assertFalse(keep_going())
            return 'acknowledged'
        self.dialer.side_effect = recover
        self.advance(121)
        self.assertNotIn('plex-down', self.control.controls())
        self.assertEqual(self.manager.status()['history'][0]['result'], 'cancelled')

    def test_disabling_during_a_call_cancels_it(self):
        self.configure()
        self.manager.tick()
        def disable(_settings, _message, keep_going, _root):
            self.manager.save(VoiceSettingsChange(username='17770000000101', destination='+12025550123'), 'admin')
            self.assertFalse(keep_going())
            return 'cancelled'
        self.dialer.side_effect = disable
        self.advance(121)
        self.advance(1000)
        self.dialer.assert_called_once()

    def test_daily_cap_is_shared_across_incidents_and_persisted(self):
        self.configure(daily_limit=1)
        self.manager.tick()
        self.advance(121)
        self.manager = VoiceManager(self.config, self.control, self.dialer, self.clock)
        another = {**self.insight, 'fingerprint': 'other-down'}
        self.advance(200, [another])
        self.advance(200, [another])
        self.dialer.assert_called_once()

    def test_test_call_works_with_automatic_alerts_off_and_deduplicates(self):
        self.manager.save(VoiceSettingsChange(username='17770000000101', password='test-only-password', destination='+12025550123'), 'admin')
        self.manager.request_test('admin')
        with self.assertRaises(ValueError):
            self.manager.request_test('admin')
        self.dialer.return_value = 'acknowledged'
        self.manager.tick()
        self.dialer.assert_called_once()
        self.assertEqual(self.control.controls(), {})

    def test_high_severity_requires_explicit_configuration(self):
        self.configure()
        self.insight['severity'] = 'high'
        self.snapshot([self.insight])
        self.manager.tick()
        self.advance(121)
        self.dialer.assert_not_called()

    def test_registration_check_needs_no_destination_or_phone_call_allowance(self):
        self.manager.save(VoiceSettingsChange(username='17770000000101', password='test-only-password', daily_limit=1), 'admin')
        with self.manager.connect() as db:
            db.execute("INSERT INTO calls(fingerprint,ts,result) VALUES('used-allowance',?,'not_answered')", (int(self.clock()),))
        self.dialer.registration.return_value = 'registration_ok'
        self.manager.request_registration('admin')
        with self.assertRaises(ValueError):
            self.manager.request_registration('admin')
        self.manager.tick()
        self.dialer.assert_not_called()
        self.dialer.registration.assert_called_once()
        self.assertEqual(self.manager.status()['registration']['result'], 'registration_ok')
        with self.manager.connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM calls WHERE fingerprint<>''").fetchone()[0], 1)

    def test_registration_proof_is_invalidated_by_a_settings_change(self):
        self.configure()
        self.dialer.registration.return_value = 'registration_ok'
        self.manager.request_registration('admin')
        self.manager.tick()
        self.assertEqual(self.manager.status()['registration']['result'], 'registration_ok')
        self.configure()
        self.assertEqual(self.manager.status()['registration']['result'], 'not_checked')

    def test_existing_call_history_database_migrates_without_losing_history(self):
        with self.manager.connect() as db:
            db.execute('DROP TABLE calls')
            db.execute("CREATE TABLE calls(id INTEGER PRIMARY KEY AUTOINCREMENT,fingerprint TEXT NOT NULL,ts INTEGER NOT NULL,result TEXT NOT NULL,actor TEXT NOT NULL DEFAULT '')")
            db.execute("INSERT INTO calls(fingerprint,ts,result) VALUES('prior-call',100,'not_answered')")
        upgraded = VoiceManager(self.config, self.control, self.dialer, self.clock)
        self.assertEqual(upgraded.status()['history'][0]['result'], 'not_answered')
        with upgraded.connect() as db:
            self.assertIn('config_revision', {row['name'] for row in db.execute('PRAGMA table_info(calls)')})


class VoiceWebTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        runtime = patch('edgewatch.voice.dependencies', return_value={
            'sip_client': True, 'speech': True, 'sip_modules': True,
        })
        runtime.start()
        self.addCleanup(runtime.stop)

    async def test_optional_voice_storage_failure_does_not_disable_dashboard(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix='.voice-unavailable-') as temporary:
            root = Path(temporary)
            path = root / 'config.toml'
            path.write_text(f'[app]\ndata_dir="{root / "data"}"\nruntime_dir="{root / "run"}"\n[web]\nallowed_hosts=["localhost"]\n')
            with patch('edgewatch.web.VoiceManager', side_effect=PermissionError):
                app = create_app(str(path))
            (root / 'run').mkdir()
            (root / 'run/latest.json').write_text('{}')
            result = await asgi_request(app, 'GET', '/healthz', headers={'host': 'localhost'})
            self.assertEqual(result[0], 200)

    async def test_admin_access_csrf_validation_and_secret_omission(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix='.voice-web-test-') as temporary:
            root = Path(temporary)
            path = root / 'config.toml'
            path.write_text(f'[app]\ndata_dir="{root / "data"}"\nruntime_dir="{root / "run"}"\n[web]\nallowed_hosts=["localhost"]\n')
            app = create_app(str(path))
            headers = {'host': 'localhost', 'origin': 'http://localhost', 'content-type': 'application/json',
                       'x-auth-request-email': 'admin@example.invalid', 'x-auth-request-groups': 'EdgeWatch.Admin'}
            self.assertEqual((await asgi_request(app, 'GET', '/api/v1/admin/voice', headers={'host': 'localhost'}))[0], 401)
            self.assertEqual((await asgi_request(app, 'GET', '/api/v1/admin/voice', headers={**headers, 'x-auth-request-groups': 'EdgeWatch.Viewer'}))[0], 403)
            data = json.dumps({'username': '17770000000101', 'password': 'secret-only', 'destination': '+12025550123'}).encode()
            self.assertEqual((await asgi_request(app, 'POST', '/api/v1/admin/voice/settings', headers=headers, body=data))[0], 403)
            headers['x-edgewatch-action'] = 'admin-voice-settings'
            result = await asgi_request(app, 'POST', '/api/v1/admin/voice/settings', headers=headers, body=data)
            self.assertEqual(result[0], 200, result[2])
            self.assertNotIn(b'secret-only', result[2])
            self.assertTrue(json.loads(result[2])['password_configured'])
            self.assertEqual((await asgi_request(app, 'POST', '/api/v1/admin/voice/settings', headers={**headers, 'origin': 'https://evil.example'}, body=data))[0], 403)
            register_headers = {**headers, 'x-edgewatch-action': 'admin-voice-register'}
            self.assertEqual((await asgi_request(app, 'POST', '/api/v1/admin/voice/register', headers={**register_headers, 'x-auth-request-groups':'EdgeWatch.Viewer'}, body=b'{}'))[0], 403)
            self.assertEqual((await asgi_request(app, 'POST', '/api/v1/admin/voice/register', headers=register_headers, body=b'{}'))[0], 200)


if __name__ == '__main__':
    unittest.main()

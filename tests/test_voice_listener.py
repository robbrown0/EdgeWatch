import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from edgewatch.voice_listener import managed_voice_listener


class VoiceListenerTests(unittest.TestCase):
    def test_kernel_inode_and_service_evidence_when_process_labels_are_restricted(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix='.voice-inode-') as temporary:
            root = Path(temporary)
            proc = root / 'proc'
            process = proc / '123'
            process.mkdir(parents=True)
            voice = root / 'control/callcentric'
            session = voice / 'sip-session-test'
            session.mkdir(parents=True)
            uid = os.getuid()
            (process / 'status').write_text(f'Uid:\t{uid}\t{uid}\t{uid}\t{uid}\n')
            (process / 'cgroup').write_text('0::/system.slice/edgewatch-web.service\n')
            (process / 'cmdline').write_bytes(('/usr/bin/baresip\0-f\0' + str(session) + '\0').encode())
            (process / 'stat').write_text('123 (baresip) S' + ' 0' * 18 + ' 100')
            (process / 'exe').symlink_to('/usr/bin/baresip')
            (process / 'cwd').symlink_to(session)
            (voice / 'listeners.json').write_text(json.dumps({'pid':123,'start':'100','updated':time.time(),'inodes':[777]}))
            (voice / 'listeners.json').chmod(0o600)
            with patch('edgewatch.voice_listener.pwd.getpwnam', return_value=SimpleNamespace(pw_uid=uid)):
                args = {'proc':proc,'voice_root':voice,'inode':777,'socket_uid':uid,'socket_cgroup':'/system.slice/edgewatch-web.service'}
                self.assertTrue(managed_voice_listener('udp', 5072, None, **args))
                self.assertFalse(managed_voice_listener('udp', 5072, None, **{**args,'inode':778}))
                self.assertFalse(managed_voice_listener('udp', 5072, None, **{**args,'socket_uid':uid+1}))
                self.assertFalse(managed_voice_listener('udp', 5072, None, **{**args,'socket_cgroup':'/system.slice/other.service'}))

    def test_only_managed_process_known_ports_and_web_cgroup_are_recognized(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix='.voice-listener-') as temporary:
            proc = Path(temporary)
            process = proc / '123'
            process.mkdir()
            (process / 'exe').symlink_to('/usr/bin/baresip')
            (process / 'status').write_text('Uid:\t997\t997\t997\t997\n')
            (process / 'cgroup').write_text('0::/system.slice/edgewatch-web.service\n')
            session = '/var/lib/edgewatch/control/callcentric/sip-session-test'
            (process / 'cmdline').write_bytes(('/usr/bin/baresip\0-f\0' + session + '\0').encode())
            (process / 'cwd').symlink_to(session)
            with patch('edgewatch.voice_listener.pwd.getpwnam', return_value=SimpleNamespace(pw_uid=997)):
                self.assertTrue(managed_voice_listener('udp', 5072, 123, proc))
                self.assertTrue(managed_voice_listener('tcp', 5072, 123, proc))
                self.assertTrue(managed_voice_listener('udp', 42000, 123, proc))
                self.assertTrue(managed_voice_listener('tcp', 42000, 123, proc))
                self.assertTrue(managed_voice_listener('udp', 9999, 123, proc))
                (process / 'cmdline').write_bytes(b'/usr/bin/baresip\0-f\0/other/session\0')
                self.assertFalse(managed_voice_listener('udp', 5072, 123, proc))
                (process / 'cmdline').write_bytes(('/usr/bin/baresip\0-f\0' + session + '\0').encode())
                (process / 'cgroup').write_text('0::/system.slice/other.service\n')
                self.assertFalse(managed_voice_listener('udp', 5072, 123, proc))
                (process / 'cgroup').write_text('0::/system.slice/edgewatch-web.service\n')
                (process / 'status').write_text('Uid:\t1000\t1000\t1000\t1000\n')
                self.assertFalse(managed_voice_listener('udp', 5072, 123, proc))

    def test_absent_or_unrelated_process_does_not_suppress_exposure_findings(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix='.voice-unrelated-') as temporary:
            proc = Path(temporary)
            self.assertFalse(managed_voice_listener('udp', 5072, None, proc))
            self.assertFalse(managed_voice_listener('udp', 5072, 123, proc))

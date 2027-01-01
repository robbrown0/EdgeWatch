"""Real SIP/RTP/DTMF interoperability on loopback. Never contacts Callcentric."""
from __future__ import annotations

import concurrent.futures
import socket
import struct
import tempfile
import time
import unittest
from pathlib import Path

from edgewatch.voice_sip import SipDialer, dependencies


def receive_call(sip, media, digit, expected_number):
    """Minimal local SIP peer: answer, observe actual G.711 audio, send RFC4733 input."""
    sip.settimeout(15)
    media.settimeout(10)
    data, remote = sip.recvfrom(16384)
    text = data.decode()
    if not text.startswith('INVITE '):
        raise AssertionError('Expected an outbound SIP INVITE')
    if not text.startswith('INVITE sip:' + expected_number + '@'):
        raise AssertionError('The wire destination does not match Callcentric dialing rules')
    header, _body = text.split('\r\n\r\n', 1)
    headers = {}
    for line in header.split('\r\n')[1:]:
        key, value = line.split(':', 1)
        headers.setdefault(key.lower(), []).append(value.strip())
    sdp = ('v=0\r\no=loopback 1 1 IN IP4 127.0.0.1\r\ns=EdgeWatch local test\r\n'
           'c=IN IP4 127.0.0.1\r\nt=0 0\r\n'
           f'm=audio {media.getsockname()[1]} RTP/AVP 0 101\r\n'
           'a=rtpmap:0 PCMU/8000\r\na=rtpmap:101 telephone-event/8000\r\n'
           'a=fmtp:101 0-16\r\na=sendrecv\r\n')
    response = ['SIP/2.0 200 OK']
    response.extend('Via: ' + value for value in headers['via'])
    response.extend(['From: ' + headers['from'][0], 'To: ' + headers['to'][0] + ';tag=local-test',
                     'Call-ID: ' + headers['call-id'][0], 'CSeq: ' + headers['cseq'][0],
                     f'Contact: <sip:receiver@127.0.0.1:{sip.getsockname()[1]}>',
                     'Content-Type: application/sdp', 'Content-Length: ' + str(len(sdp))])
    sip.sendto(('\r\n'.join(response) + '\r\n\r\n' + sdp).encode(), remote)
    heard_audio = False
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        packet, peer = media.recvfrom(4096)
        if len(packet) > 12 and packet[1] & 127 == 0 and any(value not in (0xff, 0x7f) for value in packet[12:]):
            heard_audio = True
            break
    if not heard_audio:
        raise AssertionError('No spoken G.711 audio arrived')
    # The same event timestamp, increasing durations and repeated end packets.
    for sequence in range(8):
        end = sequence >= 5
        header = struct.pack('!BBHII', 0x80, 101 | (0x80 if sequence == 0 else 0), sequence + 1, 123456, 7654321)
        event = struct.pack('!BBH', int(digit), 10 | (0x80 if end else 0), min(sequence + 1, 6) * 160)
        media.sendto(header + event, peer)
        time.sleep(0.02)
    return heard_audio


@unittest.skipUnless(all(dependencies().values()), 'Optional SIP and speech runtime not installed')
class NativeSipTests(unittest.TestCase):
    def test_provider_rejection_is_not_reported_as_no_answer(self):
        with (tempfile.TemporaryDirectory(dir=Path.cwd(), prefix='.sip-rejected-') as temporary,
              socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sip):
            sip.bind(('127.0.0.1', 0))
            def reject_peer():
                sip.settimeout(10)
                request, remote = sip.recvfrom(16384)
                self.assertTrue(request.startswith(b'INVITE '))
                lines = ['SIP/2.0 403 Forbidden']
                for line in request.decode().split('\r\n\r\n', 1)[0].split('\r\n')[1:]:
                    if line.split(':', 1)[0].lower() in {'via', 'from', 'to', 'call-id', 'cseq'}:
                        lines.append(line)
                lines.append('Content-Length: 0')
                sip.sendto(('\r\n'.join(lines) + '\r\n\r\n').encode(), remote)
            dialer = SipDialer()
            dialer.domain = '127.0.0.1:' + str(sip.getsockname()[1])
            dialer.sip_listen = '127.0.0.1:0'
            dialer.register_seconds = 0
            try:
                with concurrent.futures.ThreadPoolExecutor() as executor:
                    peer = executor.submit(reject_peer)
                    result = dialer({'username':'17770000000101','password':'test-only','destination':'+12025550123'},
                                    'Local EdgeWatch test.', lambda:True, Path(temporary))
                    peer.result(timeout=15)
                    self.assertEqual(result, 'provider_rejected')
                    self.assertEqual(dialer.status()['last_call_code'], 403)
            finally:
                dialer.close()

    def test_registration_stays_connected_and_renews_without_an_invite(self):
        with (tempfile.TemporaryDirectory(dir=Path.cwd(), prefix='.sip-register-') as temporary,
              socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sip):
            sip.bind(('127.0.0.1', 0))
            def register_peer():
                sip.settimeout(12)
                registrations = 0
                while registrations < 2:
                    request, remote = sip.recvfrom(16384)
                    text = request.decode()
                    self.assertTrue(text.startswith('REGISTER '), 'Registration must not place a phone call')
                    headers = {}
                    for line in text.split('\r\n\r\n', 1)[0].split('\r\n')[1:]:
                        key, value = line.split(':', 1)
                        headers.setdefault(key.lower(), []).append(value.strip())
                    response = ['SIP/2.0 200 OK']
                    response.extend('Via: ' + value for value in headers['via'])
                    for key in ['from', 'to', 'call-id', 'cseq', 'contact']:
                        response.extend(key + ': ' + value for value in headers[key])
                    response.extend(['Expires: 4', 'Content-Length: 0'])
                    sip.sendto(('\r\n'.join(response) + '\r\n\r\n').encode(), remote)
                    registrations += 1
                return registrations
            dialer = SipDialer()
            dialer.domain = '127.0.0.1:' + str(sip.getsockname()[1])
            dialer.register_seconds = 4
            dialer.sip_listen = '127.0.0.1:0'
            try:
                with concurrent.futures.ThreadPoolExecutor() as executor:
                    peer = executor.submit(register_peer)
                    settings = {'username':'17770000000101','password':'test-only'}
                    result = dialer.registration(settings, lambda:True, Path(temporary))
                    self.assertEqual(result, 'registration_ok')
                    pid = dialer.process.pid
                    self.assertEqual(peer.result(timeout=15), 2)
                    self.assertEqual(dialer.maintain(settings, Path(temporary), lambda:True), 'registration_ok')
                    self.assertEqual(dialer.process.pid, pid)
                    self.assertEqual(dialer.status()['state'], 'registered')
            finally:
                dialer.close()
            self.assertEqual(list(Path(temporary).iterdir()), [])

    def test_real_audio_and_keypad_acknowledgement_and_snooze(self):
        for digit, expected, destination, wire_number in [
            ('1', 'acknowledged', '+12025550123', '12025550123'),
            ('9', 'snoozed', '+442079460123', '011442079460123'),
        ]:
            with self.subTest(digit=digit), tempfile.TemporaryDirectory(dir=Path.cwd(), prefix='.sip-test-') as temporary:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sip, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as media:
                    sip.bind(('127.0.0.1', 0))
                    media.bind(('127.0.0.1', 0))
                    dialer = SipDialer()
                    dialer.domain = '127.0.0.1:' + str(sip.getsockname()[1])
                    dialer.register_seconds = 0
                    dialer.sip_listen = '127.0.0.1:0'
                    try:
                        with concurrent.futures.ThreadPoolExecutor() as executor:
                            peer = executor.submit(receive_call, sip, media, digit, wire_number)
                            result = dialer({'username': '17770000000101', 'password': 'test-only', 'destination': destination},
                                            'EdgeWatch local test. Press one to acknowledge.', lambda: True, Path(temporary))
                            self.assertTrue(peer.result(timeout=15))
                            self.assertEqual(result, expected)
                            self.assertEqual(dialer.status()['state'], 'registered')
                    finally:
                        dialer.close()
                self.assertEqual(list(Path(temporary).iterdir()), [], 'Temporary SIP credentials were not removed')


if __name__ == '__main__':
    unittest.main()

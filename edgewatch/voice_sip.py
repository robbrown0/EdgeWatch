"""On-demand SIP user agent. No PBX, daemon, browser credential, or inbound API."""
from __future__ import annotations

import array
import json
import os
import shutil
import socket
import subprocess  # nosec B404
import sys
import tempfile
import time
import wave
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path

MODULE_DIR = Path('/usr/lib/baresip/modules')
MODULES = ('g711', 'aubridge', 'aufile', 'account', 'menu', 'ctrl_tcp')


def dependencies() -> dict[str, bool]:
    return {'sip_client': bool(shutil.which('baresip')),
            'speech': bool(shutil.which('espeak-ng')),
            'sip_modules': all((MODULE_DIR / (name + '.so')).is_file() for name in MODULES)}


def private_write(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as stream:
        stream.write(text)


class Netstrings:
    def __init__(self, connection: socket.socket):
        self.connection = connection
        self.pending = bytearray()

    def send(self, command: str, params: str = '') -> None:
        body = json.dumps({'command': command, 'params': params, 'token': command}).encode()
        self.connection.sendall(str(len(body)).encode() + b':' + body + b',')

    def receive(self) -> dict | None:
        deadline = time.monotonic() + 0.5
        while time.monotonic() < deadline:
            colon = self.pending.find(b':')
            if colon > 6 or (colon < 0 and len(self.pending) > 6):
                raise ValueError('Invalid SIP control frame')
            if colon >= 0:
                header = self.pending[:colon]
                if not header.isdigit():
                    raise ValueError('Invalid SIP control length')
                length = int(header)
                if length > 65536:
                    raise ValueError('SIP control frame too large')
                end = colon + 1 + length
                if len(self.pending) > end:
                    if self.pending[end] != ord(','):
                        raise ValueError('Invalid SIP control delimiter')
                    result = json.loads(self.pending[colon + 1:end])
                    del self.pending[:end + 1]
                    if not isinstance(result, dict):
                        raise ValueError('Invalid SIP control object')
                    return result
            try:
                chunk = self.connection.recv(8192)
            except TimeoutError:
                return None
            if not chunk:
                raise ConnectionError('SIP client disconnected')
            self.pending.extend(chunk)
        return None


def speech_file(directory: Path, message: str) -> None:
    """Local speech only. Pad the prompt so EOF cannot end an acknowledgement call."""
    path = directory / 'spoken.wav'
    # Fixed executable and arguments; untrusted alert text is provided only on stdin.
    subprocess.run([shutil.which('espeak-ng') or '/usr/bin/espeak-ng', '-v', 'en-us', '-s', '160',  # nosec B603
                    '-w', str(path), '--stdin'], input=message.encode(), check=True, timeout=15,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    with wave.open(str(path), 'rb') as source:
        params = source.getparams()
        audio = source.readframes(source.getnframes())
    if params.nchannels != 1 or params.sampwidth != 2:
        raise ValueError('Unexpected speech format')
    samples = array.array('h', audio)
    if sys.byteorder != 'little':
        samples.byteswap()
    resampled = array.array('h')
    for index in range(int(len(samples) * 8000 / params.framerate)):
        position = index * params.framerate / 8000
        left = int(position)
        fraction = position - left
        right = min(left + 1, len(samples) - 1)
        resampled.append(round(samples[left] * (1 - fraction) + samples[right] * fraction))
    if sys.byteorder != 'little':
        resampled.byteswap()
    audio = resampled.tobytes()
    with wave.open(str(directory / 'prompt.wav'), 'wb') as target:
        target.setparams((1, 2, 8000, 0, 'NONE', 'not compressed'))
        pause = b'\0' * (8000 * 2 * 3)
        for _ in range(4):
            target.writeframes(audio + pause)
        target.writeframes(b'\0' * (8000 * 2 * 50))
    path.unlink()


class SipDialer:
    # Overridden only by the local SIP regression; never taken from browser input.
    domain = 'callcentric.com'
    register_seconds = 60
    ring_seconds = 35
    answer_seconds = 45

    def __call__(self, settings: dict, message: str, keep_going: Callable[[], bool], root: Path) -> str:
        if not all(dependencies().values()):
            return 'dependencies_missing'
        with tempfile.TemporaryDirectory(prefix='call-', dir=root) as temporary:
            directory = Path(temporary)
            speech_file(directory, message)
            if not keep_going():
                return 'cancelled'
            with socket.socket() as reservation:
                reservation.bind(('127.0.0.1', 0))
                port = reservation.getsockname()[1]
            config = '\n'.join([
                f'module_path {MODULE_DIR}', 'sip_listen 0.0.0.0:0',
                'call_max_calls 1', 'call_local_timeout 35', 'rtp_ports 42000-42009',
                'audio_player aubridge,discard', 'audio_source aubridge,silence',
                'audio_alert aubridge,discard', 'ausrc_srate 8000', 'ausrc_channels 1',
                'auplay_srate 8000', 'auplay_channels 1', 'audio_level no',
                'module g711.so', 'module aubridge.so', 'module aufile.so',
                'module_tmp account.so', 'module_app menu.so', 'module_app ctrl_tcp.so',
                f'ctrl_tcp_listen 127.0.0.1:{port}', 'redial_attempts 0', '',
            ])
            private_write(directory / 'config', config)
            account = (f'<sip:{settings["username"]}@{self.domain};transport=udp>;'
                       f'auth_user={settings["username"]};auth_pass="{settings["password"]}";'
                       f'regint={self.register_seconds};answermode=manual;'
                       'audio_codecs=PCMU/8000/1,PCMA/8000/1;call_transfer=no;mwi=no\n')
            private_write(directory / 'accounts', account)
            # Shell-free child with a generated private configuration directory.
            process = subprocess.Popen([shutil.which('baresip') or '/usr/bin/baresip', '-f', str(directory)],  # nosec B603
                                       cwd=directory, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, start_new_session=True)
            connection = None
            try:
                startup = time.monotonic() + 8
                while connection is None:
                    if not keep_going():
                        return 'cancelled'
                    if process.poll() is not None:
                        return 'sip_start_failed'
                    try:
                        connection = socket.create_connection(('127.0.0.1', port), timeout=0.3)
                    except OSError:
                        if time.monotonic() >= startup:
                            return 'sip_start_timeout'
                        time.sleep(0.1)
                connection.settimeout(0.25)
                wire = Netstrings(connection)
                if not keep_going():
                    return 'cancelled'
                # Callcentric uses 1+NANP numbers or 011+country-code international dialing.
                digits = settings['destination'][1:]
                dial_number = digits if digits.startswith('1') else '011' + digits
                wire.send('dial', f'sip:{dial_number}@{self.domain}')
                deadline = time.monotonic() + self.ring_seconds
                answered = False
                call_id = None
                while time.monotonic() < deadline:
                    if not keep_going():
                        return 'cancelled'
                    event = wire.receive()
                    if not event:
                        continue
                    kind = event.get('type')
                    if kind == 'CALL_INCOMING':
                        return 'incoming_rejected'
                    if event.get('response') and event.get('token') == 'dial' and not event.get('ok'):
                        return 'dial_failed'
                    if kind == 'REGISTER_FAIL' and not answered:
                        return 'registration_failed'
                    if kind == 'CALL_ESTABLISHED':
                        call_id = event.get('id')
                        answered = True
                        deadline = time.monotonic() + self.answer_seconds
                        wire.send('ausrc', 'aufile,prompt.wav')
                    if kind == 'CALL_DTMF_START' and answered and event.get('id') == call_id:
                        if event.get('param') == '1':
                            return 'acknowledged'
                        if event.get('param') == '9':
                            return 'snoozed'
                    if kind == 'CALL_CLOSED':
                        return 'unacknowledged' if answered else 'not_answered'
                return 'unacknowledged' if answered else 'not_answered'
            finally:
                if connection is not None:
                    with suppress(OSError):
                        Netstrings(connection).send('hangup')
                    connection.close()
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=3)

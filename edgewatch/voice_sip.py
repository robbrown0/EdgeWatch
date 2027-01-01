"""Persistent SIP endpoint supervised by the existing web service."""
from __future__ import annotations

import array
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess  # nosec B404
import sys
import tempfile
import time
import wave
from contextlib import suppress
from pathlib import Path

MODULE_DIR = Path('/usr/lib/baresip/modules')
MODULES = ('g711', 'aubridge', 'aufile', 'account', 'menu', 'ctrl_tcp')
NEURAL_PYTHON = Path('/opt/edgewatch/voice-runtime/bin/python')
NEURAL_MODEL = Path('/opt/edgewatch/voice-models/en_US-ljspeech-medium.onnx')
NEURAL_HELPER = Path('/opt/edgewatch/voice-runtime/synthesize.py')
NEURAL_PREVIEW = Path('/opt/edgewatch/voice-models/preview.wav')
RECORDED_DIR = Path('/opt/edgewatch/voice-prompts')
TEST_MESSAGE = ('Hello. This is a test of the EdgeWatch monitoring system. '
                'Press one to confirm you received this call, or press nine to test the snooze control.')


def recorded_speech(message: str) -> Path | None:
    path = RECORDED_DIR / (hashlib.sha256(message.encode()).hexdigest() + '.wav')
    try:
        if path.stat().st_size > 10_000_000:
            return None
        with wave.open(str(path), 'rb') as source:
            if (source.getnchannels() != 1 or source.getsampwidth() != 2
                    or not 8000 <= source.getframerate() <= 48000
                    or not 0 < source.getnframes() / source.getframerate() <= 60):
                return None
        return path
    except (OSError, EOFError, wave.Error):
        return None


def recorded_voice_available() -> bool:
    return recorded_speech(TEST_MESSAGE) is not None


def voice_preview_path() -> Path | None:
    recording = recorded_speech(TEST_MESSAGE)
    if recording is not None:
        return recording
    try:
        return NEURAL_PREVIEW if neural_voice_available() and NEURAL_PREVIEW.is_file() else None
    except OSError:
        return None


def neural_voice_available() -> bool:
    try:
        return (NEURAL_PYTHON.is_file() and NEURAL_HELPER.is_file()
                and NEURAL_MODEL.is_file() and Path(str(NEURAL_MODEL) + '.json').is_file())
    except OSError:
        return False


def dependencies() -> dict[str, bool]:
    return {'sip_client': bool(shutil.which('baresip')),
            'speech': neural_voice_available() or bool(shutil.which('espeak-ng')),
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


def _spoken_audio(directory: Path, message: str, deadline: float) -> bytes:
    path = directory / 'spoken.wav'
    path.unlink(missing_ok=True)
    recording = recorded_speech(message)
    if recording is not None:
        try:
            shutil.copyfile(recording, path)
        except OSError:
            path.unlink(missing_ok=True)
    # Fixed executable and arguments; untrusted alert text is provided only on stdin.
    if not path.exists() and neural_voice_available():
        command = [str(NEURAL_PYTHON), str(NEURAL_HELPER), str(NEURAL_MODEL), str(path)]
        try:
            subprocess.run(command, input=message.encode(), check=True, timeout=max(0.1, min(45, deadline - time.monotonic())),  # nosec B603
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            path.unlink(missing_ok=True)
    if not path.exists():
        subprocess.run([shutil.which('espeak-ng') or '/usr/bin/espeak-ng', '-v', 'en-us', '-s', '160',  # nosec B603
                        '-w', str(path), '--stdin'], input=message.encode(), check=True,
                       timeout=max(0.1, min(15, deadline - time.monotonic())),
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
    path.unlink()
    return audio


def speech_file(directory: Path, message: str) -> None:
    """Compose natural recorded sentences with local fallback for new service names."""
    deadline = time.monotonic() + 45
    parts = re.split(r'(?<=[.!?])\s+', message.strip())
    if (recorded_speech(message) is None and 1 < len(parts) <= 8
            and any(recorded_speech(part) is not None for part in parts)):
        gap = b'\0' * (8000 * 2 // 8)
        audio = gap.join(_spoken_audio(directory, part, deadline) for part in parts)
    else:
        audio = _spoken_audio(directory, message, deadline)
    with wave.open(str(directory / 'prompt.wav'), 'wb') as target:
        target.setparams((1, 2, 8000, 0, 'NONE', 'not compressed'))
        pause = b'\0' * (8000 * 2 * 3)
        for _ in range(4):
            target.writeframes(audio + pause)
        target.writeframes(b'\0' * (8000 * 2 * 50))


class SipDialer:
    """One registered SIP endpoint, owned and supervised by the web worker."""
    domain = 'callcentric.com'
    register_seconds = 300
    sip_listen = '0.0.0.0:5072'
    ring_seconds = 35
    answer_seconds = 45

    def __init__(self):
        self.process = None
        self.connection = None
        self.wire = None
        self.temporary = None
        self.directory = None
        self.account_key = None
        self.registered = False
        self.registered_at = None
        self.state = 'disconnected'
        self.retry_at = 0.0
        self.failures = 0
        self.last_call_code = None
        self.root = None
        self.manifest_at = 0.0

    def _publish_listeners(self):
        if self.process is None or self.root is None or time.monotonic() - self.manifest_at < 2:
            return
        process = Path('/proc') / str(self.process.pid)
        try:
            inodes = []
            for descriptor in (process / 'fd').iterdir():
                with suppress(OSError):
                    link = os.readlink(descriptor)
                    if link.startswith('socket:['):
                        inodes.append(int(link[8:-1]))
            start = (process / 'stat').read_text().split(') ', 1)[1].split()[19]
            body = {'pid': self.process.pid, 'start': start, 'updated': time.time(), 'inodes': inodes}
            temporary = self.root / 'listeners.json.new'
            temporary.unlink(missing_ok=True)
            private_write(temporary, json.dumps(body))
            os.replace(temporary, self.root / 'listeners.json')
            self.manifest_at = time.monotonic()
        except (OSError, ValueError, IndexError):
            # Monitoring ownership evidence must not interrupt registration or calls.
            return

    def status(self):
        state = 'disconnected' if self.process is not None and self.process.poll() is not None else self.state
        return {'state': state, 'registered_at': self.registered_at,
                'last_call_code': self.last_call_code}

    def close(self):
        if self.wire is not None:
            with suppress(OSError):
                self.wire.send('hangup')
        if self.connection is not None:
            self.connection.close()
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=3)
        if self.temporary is not None:
            self.temporary.cleanup()
        self.process = self.connection = self.wire = self.temporary = self.directory = None
        if self.root is not None:
            (self.root / 'listeners.json').unlink(missing_ok=True)
        self.registered = False
        self.state = 'disconnected'

    def _failed(self, result):
        self.close()
        self.state = result
        self.failures = min(self.failures + 1, 4)
        self.retry_at = time.monotonic() + min(300, 30 * (2 ** self.failures))
        return result

    def _event(self, event):
        kind = event.get('type')
        if kind in {'CALL_PROGRESS', 'CALL_RINGING', 'CALL_CLOSED'}:
            first = str(event.get('param', '')).split(' ', 1)[0]
            if first.isdigit() and 100 <= int(first) <= 699:
                self.last_call_code = int(first)
        if kind == 'REGISTER_OK':
            self.registered = True
            self.registered_at = int(time.time())
            self.state = 'registered'
            self.failures = 0
        elif kind == 'REGISTER_FAIL':
            self.registered = False
            self.state = 'registration_failed'
        elif kind == 'CALL_INCOMING' and self.wire is not None:
            # This extension is outbound-only; never answer or bridge an incoming call.
            self.wire.send('hangup')

    def _drain(self, seconds=0.05):
        deadline = time.monotonic() + seconds
        while self.wire is not None and time.monotonic() < deadline:
            event = self.wire.receive()
            if event is None:
                break
            self._event(event)

    def _ensure(self, settings, root, keep_going):
        key = (settings.get('username', ''), settings.get('password', ''), self.domain)
        if not all(key[:2]):
            self.close()
            self.account_key = None
            return 'disconnected'
        if key != self.account_key:
            self.close()
            self.account_key = key
            self.retry_at = 0
            self.failures = 0
        if self.process is not None and self.process.poll() is None:
            self._drain()
            if self.registered:
                return 'registration_ok'
            return self._failed('registration_failed')
        if self.process is not None:
            self.close()
        if time.monotonic() < self.retry_at:
            return self.state
        dep = dependencies()
        if not dep['sip_client'] or not dep['sip_modules']:
            return self._failed('dependencies_missing')
        self.temporary = tempfile.TemporaryDirectory(prefix='sip-session-', dir=root)
        self.root = Path(root)
        self.manifest_at = 0
        self.directory = Path(self.temporary.name)
        with socket.socket() as reservation:
            reservation.bind(('127.0.0.1', 0))
            port = reservation.getsockname()[1]
        config = '\n'.join([
            f'module_path {MODULE_DIR}', f'sip_listen {self.sip_listen}',
            'call_max_calls 1', 'call_local_timeout 35', 'rtp_ports 42000-42009',
            'audio_player aubridge,discard', 'audio_source aubridge,silence',
            'audio_alert aubridge,discard', 'ausrc_srate 8000', 'ausrc_channels 1',
            'auplay_srate 8000', 'auplay_channels 1', 'audio_level no',
            'module g711.so', 'module aubridge.so', 'module aufile.so',
            'module_tmp account.so', 'module_app menu.so', 'module_app ctrl_tcp.so',
            f'ctrl_tcp_listen 127.0.0.1:{port}', 'redial_attempts 0', '',
        ])
        private_write(self.directory / 'config', config)
        private_write(self.directory / 'accounts', '')
        self.state = 'registering'
        self.process = subprocess.Popen(  # nosec B603
            [shutil.which('baresip') or '/usr/bin/baresip', '-f', str(self.directory)],
            cwd=self.directory, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, start_new_session=True,
        )
        startup = time.monotonic() + 8
        while self.connection is None:
            if not keep_going():
                self.close()
                return 'cancelled'
            if self.process.poll() is not None:
                return self._failed('sip_start_failed')
            try:
                self.connection = socket.create_connection(('127.0.0.1', port), timeout=0.3)
            except OSError:
                if time.monotonic() >= startup:
                    return self._failed('sip_start_timeout')
                time.sleep(0.1)
        self.connection.settimeout(0.25)
        self.wire = Netstrings(self.connection)
        account = (f'<sip:{settings["username"]}@{self.domain};transport=udp>;'
                   f'auth_user={settings["username"]};auth_pass="{settings["password"]}";'
                   f'regint={self.register_seconds};answermode=manual;'
                   'audio_codecs=PCMU/8000/1,PCMA/8000/1;call_transfer=no;mwi=no')
        self.wire.send('uanew', account)
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if not keep_going():
                self.close()
                return 'cancelled'
            event = self.wire.receive()
            if not event:
                continue
            self._event(event)
            if self.registered:
                return 'registration_ok'
            if event.get('type') == 'REGISTER_FAIL':
                return self._failed('registration_failed')
            if event.get('response') and event.get('token') == 'uanew':
                if not event.get('ok'):
                    return self._failed('registration_failed')
                if self.register_seconds == 0:
                    self.registered = True
                    self.state = 'registered'
                    return 'registration_ok'
        return self._failed('registration_timeout')

    def maintain(self, settings, root, keep_going):
        try:
            result = self._ensure(settings, root, keep_going)
            self._publish_listeners()
            return result
        except (OSError, ValueError):
            return self._failed('transport_failed')

    def registration(self, settings, keep_going, root):
        # An explicit check repeats the provider handshake and then keeps the endpoint online.
        self.close()
        self.retry_at = 0
        return self.maintain(settings, root, keep_going)

    def __call__(self, settings, message, keep_going, root):
        ready = self.maintain(settings, root, keep_going)
        if ready != 'registration_ok':
            return ready
        if not dependencies()['speech']:
            return 'dependencies_missing'
        speech_file(self.directory, message)
        if not keep_going():
            return 'cancelled'
        self._drain()
        digits = settings['destination'][1:]
        number = digits if digits.startswith('1') else '011' + digits
        self.last_call_code = None
        self.wire.send('dial', f'sip:{number}@{self.domain}')
        deadline = time.monotonic() + self.ring_seconds
        answered = False
        call_id = None
        try:
            while time.monotonic() < deadline:
                self._publish_listeners()
                if not keep_going():
                    return 'cancelled'
                event = self.wire.receive()
                if not event:
                    continue
                self._event(event)
                kind = event.get('type')
                if event.get('response') and event.get('token') == 'dial' and not event.get('ok'):
                    return 'dial_failed'
                if kind == 'REGISTER_FAIL':
                    return 'registration_failed'
                if kind == 'CALL_ESTABLISHED':
                    self.last_call_code = 200
                    answered = True
                    call_id = event.get('id')
                    deadline = time.monotonic() + self.answer_seconds
                    self.wire.send('ausrc', 'aufile,prompt.wav')
                if kind == 'CALL_DTMF_START' and answered and event.get('id') == call_id:
                    if event.get('param') == '1':
                        return 'acknowledged'
                    if event.get('param') == '9':
                        return 'snoozed'
                if kind == 'CALL_CLOSED':
                    first = str(event.get('param', '')).split(' ', 1)[0]
                    if first.isdigit() and 300 <= int(first) <= 699:
                        self.last_call_code = int(first)
                    if (not answered and self.last_call_code is not None and self.last_call_code >= 300
                            and self.last_call_code not in {408, 480, 486, 487}):
                        return 'provider_rejected'
                    return 'unacknowledged' if answered else 'not_answered'
            return 'unacknowledged' if answered else 'not_answered'
        finally:
            if self.wire is not None:
                with suppress(OSError):
                    self.wire.send('hangup')
                    self.wire.send('ausrc', 'aubridge,silence')
            # Keep the account and automatic SIP registration refresh alive between calls.
            for name in ('prompt.wav', 'spoken.wav'):
                (self.directory / name).unlink(missing_ok=True)

"""Persistent Callcentric escalation, isolated from telemetry and ntfy delivery."""
from __future__ import annotations

import asyncio
import fcntl
import json
import logging
import os
import re
import shutil
import sqlite3
import threading
import time
import uuid
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime

from fastapi import HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict, Field

from .voice_impact import impact_sentences
from .voice_sip import (
    TEST_MESSAGE,
    SipDialer,
    dependencies,
    neural_voice_available,
    recorded_voice_available,
    voice_preview_path,
)

LOG = logging.getLogger('edgewatch.voice')
DEFAULTS = {'enabled': False, 'username': '', 'password': '', 'destination': '',  # nosec B105
            'delay_seconds': 120, 'retry_seconds': 300, 'max_attempts': 3,
            'daily_limit': 10, 'minimum_severity': 'critical', 'revision': '', 'armed_at': 0}
RESULTS = {'acknowledged', 'snoozed', 'cancelled', 'not_answered', 'unacknowledged',
           'dependencies_missing', 'sip_start_failed', 'sip_start_timeout', 'incoming_rejected',
           'dial_failed', 'registration_failed', 'registration_ok', 'registration_timeout', 'provider_rejected', 'transport_failed'}
SCHEMA = '''
PRAGMA journal_mode=DELETE;
CREATE TABLE IF NOT EXISTS incidents (
 fingerprint TEXT PRIMARY KEY, title TEXT NOT NULL, category TEXT NOT NULL, severity TEXT NOT NULL,
 first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, next_at INTEGER NOT NULL,
 attempts INTEGER NOT NULL DEFAULT 0, state TEXT NOT NULL DEFAULT 'pending',
 result TEXT NOT NULL DEFAULT '', is_test INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS calls (
 id INTEGER PRIMARY KEY AUTOINCREMENT, fingerprint TEXT NOT NULL, ts INTEGER NOT NULL,
 result TEXT NOT NULL, actor TEXT NOT NULL DEFAULT ''
 ,config_revision TEXT NOT NULL DEFAULT '', sip_status INTEGER
);
CREATE INDEX IF NOT EXISTS calls_ts ON calls(ts);
'''


def alert_message(job: dict, snapshot: dict | None = None) -> str:
    title = ' '.join(str(job['title']).split())[:200].rstrip('.')
    introduction = 'EdgeWatch critical alert. ' if job['severity'] == 'critical' else 'EdgeWatch alert. '
    if job['category'] == 'Tunnel' and title.startswith('WireGuard peer offline:'):
        name = title.split(':', 1)[1].strip()
        identifier = re.fullmatch(r'([A-Za-z]{2,5})(\d{1,3})', name)
        if identifier:
            digits = ('zero', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine')
            name = ', '.join([*identifier[1].upper(), *(digits[int(c)] for c in identifier[2])])
        condition = f'The WireGuard connection to {name} is down. '
        if snapshot is None:
            condition += 'Services that rely on this tunnel may be unreachable. '
    else:
        condition = title + '. Open EdgeWatch for the details. '
    impact = ' '.join(impact_sentences(job, snapshot)) + ' ' if snapshot is not None else ''
    return (introduction + condition + impact
            + 'Press one to acknowledge, or press nine to pause calls for fifteen minutes.')


class VoiceSettingsChange(BaseModel):
    model_config = ConfigDict(extra='forbid')
    enabled: bool = False
    username: str = Field(default='', max_length=14)
    password: str = Field(default='', max_length=256)
    clear_password: bool = False
    destination: str = Field(default='', max_length=16)
    delay_seconds: int = Field(default=120, ge=30, le=3600)
    retry_seconds: int = Field(default=300, ge=60, le=3600)
    max_attempts: int = Field(default=3, ge=1, le=5)
    daily_limit: int = Field(default=10, ge=1, le=50)
    minimum_severity: str = Field(default='critical', pattern='^(high|critical)$')


class VoiceTestChange(BaseModel):
    model_config = ConfigDict(extra='forbid')


class VoiceManager:
    def __init__(self, config, control, dialer=None, clock=time.time):
        self.config, self.control = config, control
        self.root = config.data_dir / 'control' / 'callcentric'
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.settings_path = self.root / 'settings.json'
        self.database_path = self.root / 'voice.db'
        self.dialer = dialer or SipDialer()
        self.manage_connection = dialer is None
        self.clock = clock
        self.stop = threading.Event()
        self.lock = threading.RLock()
        self.error = ''
        with self.connect() as db:
            db.executescript(SCHEMA)
            columns = {row['name'] for row in db.execute('PRAGMA table_info(calls)')}
            if 'config_revision' not in columns:
                db.execute("ALTER TABLE calls ADD COLUMN config_revision TEXT NOT NULL DEFAULT ''")
            if 'sip_status' not in columns:
                db.execute('ALTER TABLE calls ADD COLUMN sip_status INTEGER')

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.database_path, timeout=5)
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA busy_timeout=5000')
        try:
            with db:
                yield db
        finally:
            db.close()

    def settings(self) -> dict:
        try:
            raw = json.loads(self.settings_path.read_text())
        except FileNotFoundError:
            return dict(DEFAULTS)
        # A corrupt settings file must never re-enable calling with defaults.
        if not isinstance(raw, dict):
            raise ValueError('Invalid voice configuration')
        return {**DEFAULTS, **raw}

    @staticmethod
    def configured(settings: dict) -> bool:
        return all(settings.get(key) for key in ('username', 'password', 'destination'))

    def save(self, change: VoiceSettingsChange, actor: str) -> dict:
        with self.lock:
            old = self.settings()
            candidate = {**old, **change.model_dump(exclude={'password', 'clear_password'})}
            candidate['username'] = candidate['username'].strip()
            candidate['destination'] = candidate['destination'].strip()
            if change.password:
                candidate['password'] = change.password
            elif change.clear_password:
                candidate['password'] = ''  # nosec B105
            if candidate['username'] and not re.fullmatch(r'1777\d{7}(?:\d{3})?', candidate['username']):
                raise ValueError('Use the full Callcentric SIP username, including the extension suffix if applicable')
            if candidate['destination'] and not re.fullmatch(r'\+[1-9]\d{7,14}', candidate['destination']):
                raise ValueError('Destination must include + and the country code')
            if any(ord(c) < 33 or ord(c) > 126 or c in '"\\;<>' for c in candidate['password']):
                raise ValueError('SIP password must use printable characters without spaces, quotes, backslash, semicolon or angle brackets')
            if candidate['enabled'] and not self.configured(candidate):
                raise ValueError('Configure the SIP username, password and destination before enabling calls')
            if candidate['enabled'] and not all(dependencies().values()):
                raise ValueError('The SIP client or speech runtime is unavailable')
            candidate['revision'] = uuid.uuid4().hex
            candidate['armed_at'] = int(self.clock())
            temporary = self.root / ('settings-' + uuid.uuid4().hex)
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                with os.fdopen(fd, 'w') as stream:
                    json.dump(candidate, stream)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary, self.settings_path)
            finally:
                temporary.unlink(missing_ok=True)
            self.audit('settings_saved', actor)
        return self.status()

    def audit(self, result: str, actor: str = '') -> None:
        with self.connect() as db:
            db.execute('INSERT INTO calls(fingerprint,ts,result,actor) VALUES(?,?,?,?)',
                       ('', int(self.clock()), result, actor))

    def snapshot(self) -> dict | None:
        try:
            snapshot = json.loads(self.config.snapshot_path.read_text())
            stamp = datetime.fromisoformat(snapshot['generated_at']).timestamp()
            if not 0 <= self.clock() - stamp <= max(30, self.config.sample_interval_seconds * 4):
                return None
            if not isinstance(snapshot.get('posture', {}).get('insights'), list):
                return None
            return snapshot
        except (OSError, ValueError, TypeError, KeyError):
            return None

    @staticmethod
    def eligible(snapshot: dict, settings: dict) -> dict:
        allowed = {'critical'} if settings['minimum_severity'] == 'critical' else {'high', 'critical'}
        candidates = {str(row['fingerprint']): row for row in snapshot['posture']['insights']
                      if isinstance(row, dict) and row.get('fingerprint') and row.get('severity') in allowed}
        # The tunnel call already explains affected services. Keep their dashboard findings,
        # but do not place another call for every dependent application or endpoint alias.
        roots = {key for key, row in candidates.items() if row.get('category') == 'Tunnel'}
        return {key: row for key, row in candidates.items()
                if not roots.intersection(row.get('root_cause_fingerprints') or [])}

    def reconcile(self, snapshot: dict, settings: dict, now: int) -> None:
        active = self.eligible(snapshot, settings)
        controls = self.control.controls()
        with self.connect() as db:
            for row in db.execute('SELECT * FROM incidents WHERE is_test=0').fetchall():
                fingerprint = row['fingerprint']
                if fingerprint not in active:
                    db.execute("UPDATE incidents SET state='resolved' WHERE fingerprint=?", (fingerprint,))
                elif controls.get(fingerprint, {}).get('active'):
                    db.execute("UPDATE incidents SET state='acknowledged' WHERE fingerprint=?", (fingerprint,))
                elif row['state'] == 'acknowledged':
                    db.execute("UPDATE incidents SET state='pending',attempts=0,first_seen=?,next_at=? WHERE fingerprint=?",
                               (now, now + settings['delay_seconds'], fingerprint))
            for fingerprint, row in active.items():
                muted = controls.get(fingerprint, {}).get('active')
                existing = db.execute('SELECT * FROM incidents WHERE fingerprint=?', (fingerprint,)).fetchone()
                if existing is None or existing['state'] == 'resolved':
                    db.execute('INSERT OR REPLACE INTO incidents '
                               '(fingerprint,title,category,severity,first_seen,last_seen,next_at,state) VALUES(?,?,?,?,?,?,?,?)',
                               (fingerprint, str(row.get('title', 'Critical finding'))[:240],
                                str(row.get('category', 'Monitoring'))[:100], row['severity'], now, now,
                                now + settings['delay_seconds'], 'acknowledged' if muted else 'pending'))
                else:
                    db.execute('UPDATE incidents SET title=?,category=?,severity=?,last_seen=? WHERE fingerprint=?',
                               (str(row.get('title', 'Critical finding'))[:240], str(row.get('category', 'Monitoring'))[:100],
                                row['severity'], now, fingerprint))

    def request_test(self, actor: str) -> dict:
        settings = self.settings()
        if not self.configured(settings) or not all(dependencies().values()):
            raise ValueError('Save the SIP credentials and destination before testing')
        now = int(self.clock())
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute("SELECT 1 FROM incidents WHERE is_test<>0 AND state IN ('pending','calling')").fetchone():
                raise ValueError('A test call is already pending')
            if db.execute("SELECT 1 FROM calls WHERE fingerprint<>'' AND ts>?", (now - 60,)).fetchone():
                raise ValueError('Wait at least one minute between calls')
            if db.execute("SELECT COUNT(*) FROM calls WHERE fingerprint<>'' AND ts>?", (now - 86400,)).fetchone()[0] >= settings['daily_limit']:
                raise ValueError('The rolling 24-hour call limit has been reached')
            fingerprint = 'test:' + uuid.uuid4().hex
            db.execute('INSERT INTO incidents(fingerprint,title,category,severity,first_seen,last_seen,next_at,is_test) '
                       "VALUES(?,?,?,'critical',?,?,?,1)", (fingerprint, 'This is an EdgeWatch test call', 'Test', now, now, now))
        self.audit('test_requested', actor)
        return {'queued': True, 'detail': 'A test call will be placed to the saved destination'}

    def request_registration(self, actor: str) -> dict:
        settings = self.settings()
        dep = dependencies()
        if not settings['username'] or not settings['password'] or not dep['sip_client'] or not dep['sip_modules']:
            raise ValueError('Save the SIP username and password before checking registration')
        now = int(self.clock())
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute("SELECT 1 FROM incidents WHERE is_test<>0 AND state IN ('pending','calling')").fetchone():
                raise ValueError('A registration check or test call is already pending')
            if db.execute("SELECT 1 FROM calls WHERE result LIKE 'registration_%' AND ts>?", (now - 30,)).fetchone():
                raise ValueError('Wait thirty seconds between registration checks')
            fingerprint = 'registration:' + uuid.uuid4().hex
            db.execute('INSERT INTO incidents(fingerprint,title,category,severity,first_seen,last_seen,next_at,is_test) '
                       "VALUES(?,?,?,'critical',?,?,?,2)", (fingerprint, 'Callcentric registration check', 'Registration', now, now, now))
        self.audit('registration_requested', actor)
        return {'queued': True, 'detail': 'Checking the saved SIP registration. No phone call will be placed.'}

    def status(self) -> dict:
        settings = self.settings()
        with self.connect() as db:
            history = [dict(row) for row in db.execute('SELECT id,ts,result,actor,sip_status FROM calls ORDER BY id DESC LIMIT 12')]
            pending = db.execute("SELECT COUNT(*) FROM incidents WHERE state IN ('pending','calling')").fetchone()[0]
            registration = db.execute("SELECT ts,result FROM calls WHERE config_revision=? AND result LIKE 'registration_%' ORDER BY id DESC LIMIT 1",
                                      (settings['revision'],)).fetchone()
        safe = {key: value for key, value in settings.items() if key not in {'password', 'revision', 'armed_at'}}
        return {'settings': safe, 'password_configured': bool(settings['password']),
                'configured': bool(self.configured(settings)), 'dependencies': dependencies(),
                'history': history, 'pending': pending, 'worker_error': self.error,
                'snapshot_fresh': self.snapshot() is not None,
                'connection': self.dialer.status() if self.manage_connection else {'state': 'disconnected'},
                'registration': dict(registration) if registration is not None else {'result': 'not_checked', 'ts': None},
                'registration_ready': bool(settings['username'] and settings['password']),
                'voice': {'professional': neural_voice_available() or recorded_voice_available(),
                          'preview_available': voice_preview_path() is not None,
                          'recorded_alerts': recorded_voice_available(),
                          'name': 'Conversational voice · recorded alerts with local fallback' if recorded_voice_available()
                          else 'Professional US English · local neural voice' if neural_voice_available() else 'Standard local voice'}}

    def tick(self) -> None:
        settings = self.settings()
        if self.manage_connection:
            self.dialer.maintain(settings, self.root, lambda: not self.stop.is_set())
        now = int(self.clock())
        snapshot = self.snapshot()
        if snapshot is not None:
            self.reconcile(snapshot, settings, now)
        dep = dependencies()
        if not settings['username'] or not settings['password'] or not dep['sip_client'] or not dep['sip_modules']:
            return
        calls_ready = bool(self.configured(settings) and all(dep.values()))
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            job = db.execute("SELECT * FROM incidents WHERE state='pending' AND next_at<=? AND "
                             '(is_test=2 OR (is_test=1 AND ?) OR (? AND ? AND ? AND is_test=0 AND attempts<? AND first_seen<=?)) '
                             'ORDER BY is_test DESC,next_at LIMIT 1',
                             (now, calls_ready, calls_ready, settings['enabled'], snapshot is not None, settings['max_attempts'],
                              now - settings['delay_seconds'])).fetchone()
            if job is None or (not job['is_test'] and now < settings['armed_at'] + settings['delay_seconds']):
                return
            job = dict(job)
            registration_only = job['is_test'] == 2
            # Reserve attempts before dialing, including failures and process interruptions.
            if not registration_only and db.execute("SELECT COUNT(*) FROM calls WHERE fingerprint<>'' AND ts>?", (now - 86400,)).fetchone()[0] >= settings['daily_limit']:
                return
            if not registration_only and db.execute("SELECT 1 FROM calls WHERE fingerprint<>'' AND ts>?", (now - 60,)).fetchone():
                return
            db.execute("UPDATE incidents SET state='calling',attempts=attempts+1 WHERE fingerprint=?", (job['fingerprint'],))
            call_id = db.execute('INSERT INTO calls(fingerprint,ts,result,config_revision) VALUES(?,?,?,?)',
                                 ('' if registration_only else job['fingerprint'], now,
                                  'registration_checking' if registration_only else 'calling', settings['revision'])).lastrowid
        def keep_going():
            if self.stop.is_set():
                return False
            current = self.settings()
            if current['revision'] != settings['revision']:
                return False
            if job['is_test']:
                return True
            fresh = self.snapshot()
            return bool(current['enabled'] and fresh is not None
                        and job['fingerprint'] in self.eligible(fresh, current)
                        and not self.control.controls().get(job['fingerprint'], {}).get('active'))

        message = alert_message(job, self.snapshot())
        if job['is_test'] == 1:
            message = TEST_MESSAGE
        try:
            if not keep_going():
                result = 'cancelled'
            elif registration_only:
                result = self.dialer.registration(settings, keep_going, self.root)
            else:
                result = self.dialer(settings, message, keep_going, self.root)
            if result not in RESULTS:
                result = 'transport_failed'
        except Exception:
            # SIP diagnostics may contain authentication material. Store only a fixed result code.
            result = 'transport_failed'
        now = int(self.clock())
        if result in {'acknowledged', 'snoozed'} and not keep_going():
            result = 'cancelled'
        if result == 'acknowledged' and not job['is_test']:
            self.control.acknowledge(fingerprint=job['fingerprint'], title=job['title'],
                                     category=job['category'], severity=job['severity'],
                                     actor='Callcentric voice acknowledgement', now_epoch=now)
        terminal = bool(job['is_test'] or result == 'acknowledged')
        next_at = now + (900 if result == 'snoozed' else settings['retry_seconds'])
        with self.connect() as db:
            sip_status = self.dialer.status().get('last_call_code') if self.manage_connection and not registration_only else None
            db.execute('UPDATE calls SET result=?,sip_status=? WHERE id=?', (result, sip_status, call_id))
            db.execute('UPDATE incidents SET state=?,result=?,next_at=? WHERE fingerprint=?',
                       ('done' if terminal else 'pending', result, next_at, job['fingerprint']))
            db.execute("DELETE FROM calls WHERE ts<?", (now - 90 * 86400,))
            db.execute("DELETE FROM incidents WHERE state IN ('done','resolved') AND last_seen<?", (now - 7 * 86400,))

    @asynccontextmanager
    async def lifespan(self):
        lease = None
        try:
            lease = (self.root / 'worker.lock').open('a')
            fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            lease.close()
            yield
            return
        except OSError:
            if lease is not None:
                lease.close()
            self.error = 'Voice worker could not acquire its process lease; calling is paused'
            yield
            return
        try:
            self.stop.clear()
            # Clean credentials from interrupted child processes only after owning the worker lease.
            for directory in [*self.root.glob('call-*'), *self.root.glob('sip-session-*')]:
                if directory.is_dir() and not directory.is_symlink():
                    shutil.rmtree(directory)
            with self.connect() as db:
                db.execute("UPDATE calls SET result='interrupted' WHERE result IN ('calling','registration_checking')")
                db.execute("UPDATE incidents SET state='pending',next_at=? WHERE state='calling'",
                           (int(self.clock()) + 300,))
        except (OSError, sqlite3.Error):
            lease.close()
            self.error = 'Voice storage recovery failed; calling is paused'
            yield
            return
        async def loop():
            while not self.stop.is_set():
                try:
                    await asyncio.to_thread(self.tick)
                    self.error = ''
                except Exception:
                    self.error = 'Voice worker could not evaluate alerts; calling is paused'
                    LOG.error('Voice escalation paused after a configuration or storage error')
                for _ in range(10):
                    if self.stop.is_set():
                        break
                    await asyncio.sleep(0.5)
        task = asyncio.create_task(loop())
        try:
            yield
        finally:
            self.stop.set()
            await task
            if self.manage_connection:
                self.dialer.close()
            lease.close()

    def register(self, app, require_admin) -> None:
        @app.get('/api/v1/admin/voice/preview', include_in_schema=False)
        async def preview(request: Request):
            require_admin(request)
            path = voice_preview_path()
            if path is None:
                raise HTTPException(status_code=404, detail='Professional voice preview is not installed')
            return FileResponse(path, media_type='audio/wav')

        @app.get('/api/v1/admin/voice', include_in_schema=False)
        async def status(request: Request):
            require_admin(request)
            return await asyncio.to_thread(self.status)

        @app.post('/api/v1/admin/voice/settings', include_in_schema=False)
        async def save(change: VoiceSettingsChange, request: Request):
            actor = require_admin(request).actor
            try:
                return await asyncio.to_thread(self.save, change, actor)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

        @app.post('/api/v1/admin/voice/test', include_in_schema=False)
        async def test(_change: VoiceTestChange, request: Request):
            actor = require_admin(request).actor
            try:
                return await asyncio.to_thread(self.request_test, actor)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

        @app.post('/api/v1/admin/voice/register', include_in_schema=False)
        async def registration(_change: VoiceTestChange, request: Request):
            actor = require_admin(request).actor
            try:
                return await asyncio.to_thread(self.request_registration, actor)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

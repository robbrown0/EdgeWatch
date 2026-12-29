"""Identify only the SIP sockets owned by EdgeWatch's supervised endpoint."""
import json
import pwd
import time
from pathlib import Path


def managed_voice_listener(protocol: str, port: int, pid: int | None, proc: Path = Path('/proc'),
                           voice_root: Path = Path('/var/lib/edgewatch/control/callcentric'), inode: int | None = None,
                           socket_uid: int | None = None, socket_cgroup: str = '') -> bool:
    if not 1 <= port <= 65535:
        return False
    if protocol not in {'tcp', 'udp'}:
        return False
    try:
        uid = str(pwd.getpwnam('edgewatch').pw_uid)
        proven_inode = False
        if pid is None:
            if socket_uid != int(uid) or 'edgewatch-web.service' not in socket_cgroup.split('/'):
                return False
            manifest = voice_root / 'listeners.json'
            info = manifest.stat()
            if info.st_uid != int(uid) or info.st_mode & 0o022:
                return False
            data = json.loads(manifest.read_text())
            if inode is None or inode not in data['inodes'] or not 0 <= time.time() - data['updated'] < 120:
                return False
            pid = int(data['pid'])
            process = proc / str(pid)
            start = (process / 'stat').read_text().split(') ', 1)[1].split()[19]
            if start != data['start']:
                return False
            proven_inode = True
        process = proc / str(int(pid))
        try:
            if str((process / 'exe').resolve()) != '/usr/bin/baresip':
                return False
        except PermissionError:
            if not proven_inode:
                return False
        lines = (process / 'status').read_text().splitlines()
        ids = next(line.split()[1:] for line in lines if line.startswith('Uid:'))
        if ids[:2] != [uid, uid]:
            return False
        arguments = [value.decode() for value in (process / 'cmdline').read_bytes().split(b'\0') if value]
        if len(arguments) != 3 or arguments[1] != '-f':
            return False
        directory = Path(arguments[2]).resolve()
        if directory.parent != voice_root.resolve() or not directory.name.startswith('sip-session-'):
            return False
        try:
            if (process / 'cwd').resolve() != directory:
                return False
        except PermissionError:
            if not proven_inode:
                return False
        # The SIP library also owns ephemeral DNS and transport sockets. Trust only
        # this exact executable, user, service cgroup, and private session directory.
        return any('edgewatch-web.service' in line.split('/') for line in (process / 'cgroup').read_text().splitlines())
    except (OSError, ValueError, KeyError, IndexError, StopIteration):
        return False

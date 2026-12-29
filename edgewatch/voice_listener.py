"""Identify only the SIP sockets owned by EdgeWatch's supervised endpoint."""
import pwd
from pathlib import Path


def managed_voice_listener(protocol: str, port: int, pid: int | None, proc: Path = Path('/proc'),
                           voice_root: Path = Path('/var/lib/edgewatch/control/callcentric')) -> bool:
    if not pid or not 1 <= port <= 65535:
        return False
    if protocol not in {'tcp', 'udp'}:
        return False
    try:
        process = proc / str(int(pid))
        if str((process / 'exe').resolve()) != '/usr/bin/baresip':
            return False
        uid = str(pwd.getpwnam('edgewatch').pw_uid)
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
        if (process / 'cwd').resolve() != directory:
            return False
        # The SIP library also owns ephemeral DNS and transport sockets. Trust only
        # this exact executable, user, service cgroup, and private session directory.
        return any('edgewatch-web.service' in line.split('/') for line in (process / 'cgroup').read_text().splitlines())
    except (OSError, ValueError, KeyError, StopIteration):
        return False

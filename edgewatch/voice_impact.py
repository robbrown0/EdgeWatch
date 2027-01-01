"""Bounded service impact from existing topology and confirmed endpoint evidence."""
from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit


def _text(value, limit=160):
    return ' '.join(str(value or '').split())[:limit]


def _belongs_to_peer(service, peer, checks, topology):
    if service.get('peer_name'):
        return _text(service['peer_name']).casefold() == _text(peer.get('name')).casefold()
    networks = []
    for address in peer.get('allowed_ips', []):
        try:
            networks.append(ipaddress.ip_network(address, strict=False))
        except ValueError:
            continue
    def in_peer(address):
        try:
            ip = ipaddress.ip_address(address)
            return any(ip in network for network in networks)
        except ValueError:
            return False
    for name in service.get('check_names', []):
        check = checks.get(_text(name).casefold(), {})
        try:
            host = urlsplit(str(check.get('url', ''))).hostname or ''
        except ValueError:
            continue
        if in_peer(host):
            return True
        for route in topology.get('proxy_routes', []):
            if (isinstance(route, (list, tuple)) and len(route) >= 2
                    and _text(route[0]).casefold() == host.casefold() and in_peer(str(route[1]))):
                return True
    return False


def _confirmed_value(check, snapshot):
    fresh = True
    if check.get('last_checked_epoch') is not None and snapshot.get('generated_epoch') is not None:
        try:
            age = float(snapshot['generated_epoch']) - float(check['last_checked_epoch'])
            fresh = -30 <= age <= 600
        except (ValueError, TypeError):
            fresh = False
    value = check.get('ok')
    confirmed = not check.get('pending') and fresh and isinstance(value, bool)
    if confirmed and value is False:
        try:
            confirmed = int(check.get('failure_attempts', 1)) >= max(1, int(check.get('required_attempts', 1)))
        except (ValueError, TypeError):
            confirmed = False
    return value if confirmed else None


def service_availability(service, checks, snapshot):
    """Application outage requires fresh, confirmed failure of every monitored path."""
    signals = [_confirmed_value(checks.get(_text(name).casefold(), {}), snapshot)
               for name in service.get('check_names', [])]
    if True in signals:
        return 'healthy'
    if signals and all(value is False for value in signals):
        return 'unavailable'
    return 'unknown'


def critical_service_findings(snapshot):
    """Explicitly configured user-facing outages, independently of tunnel health."""
    topology = snapshot.get('topology') or {}
    checks = {_text(row.get('name')).casefold(): row for row in snapshot.get('url_checks', []) if isinstance(row, dict)}
    findings = []
    for service in topology.get('services', []):
        if not isinstance(service, dict) or not service.get('name'):
            continue
        state = service_availability(service, checks, snapshot)
        failed_paths = [name for name in service.get('check_names', [])
                        if _confirmed_value(checks.get(_text(name).casefold(), {}), snapshot) is False]
        if state == 'unavailable' and service.get('critical_when_unavailable') is True:
            title_prefix = 'Service unavailable: '
        elif (failed_paths and service.get('critical_when_degraded') is True
              and service.get('check_policy', 'all') == 'all'):
            state = 'degraded'
            title_prefix = 'Service access degraded: '
        else:
            continue
        label = _text(service.get('impact_label') or service['name'], 60).rstrip('.!?')
        roots = [f"wg-{peer['name']}" for peer in snapshot.get('wireguard', [])
                 if isinstance(peer, dict) and peer.get('name') and peer.get('online') is False
                 and _belongs_to_peer(service, peer, checks, topology)]
        findings.append({'severity': 'critical', 'category': 'Availability',
                         'title': title_prefix + label + ('. Failed: ' + _text(', '.join(failed_paths), 100)
                                                         if state == 'degraded' else ''),
                         'detail': 'Confirmed failed service paths: ' + ', '.join(failed_paths) + '.',
                         'remediation': 'Check the application, its public endpoints, proxy and tunnel routing.',
                         'fingerprint': 'service-unavailable:' + _text(service['name']),
                         'availability_state': state, 'impact_label': label,
                         'impact_priority': service.get('impact_priority', 50),
                         'root_cause_fingerprints': roots})
    return findings


def service_impact(job, snapshot):
    """Return up to three failed services; never equate a lost peer with application failure."""
    topology = snapshot.get('topology') or {}
    checks = {_text(row.get('name')).casefold(): row for row in snapshot.get('url_checks', []) if isinstance(row, dict)}
    services = [row for row in topology.get('services', []) if isinstance(row, dict)]
    peer = None
    if job.get('category') == 'Tunnel':
        name = _text(job.get('title')).removeprefix('WireGuard peer offline:').strip().casefold()
        peer = next((row for row in snapshot.get('wireguard', [])
                     if isinstance(row, dict) and _text(row.get('name')).casefold() == name), None)
        if peer is None:
            return [], 'unknown'
    failed, states = {}, []
    for service in services:
        try:
            priority = max(0, min(100, int(service.get('impact_priority', 50))))
        except (ValueError, TypeError):
            continue
        if not priority or not service.get('name'):
            continue
        if peer is not None and not _belongs_to_peer(service, peer, checks, topology):
            continue
        state = service_availability(service, checks, snapshot)
        states.append(state)
        if state == 'unavailable':
            label = _text(service.get('impact_label') or service['name'], 60).rstrip('.!?')
            key = _text(service['name']).casefold()
            failed[key] = max(failed.get(key, (0, label)), (priority, label))
    names = [label for _priority, label in sorted(failed.values(), key=lambda row: (-row[0], row[1].casefold()))[:3]]
    return names, 'unavailable' if names else 'healthy' if states and all(s == 'healthy' for s in states) else 'unknown'


def impact_sentences(job, snapshot):
    names, state = service_impact(job, snapshot)
    sentences = [name + ' is unavailable.' for name in names]
    root = 'wg-' + _text(job.get('title')).removeprefix('WireGuard peer offline:').strip()
    degraded = [row for row in critical_service_findings(snapshot) if row['availability_state'] == 'degraded'
                and isinstance(row['impact_priority'], int) and row['impact_priority'] > 0
                and (job.get('category') != 'Tunnel' or root in row['root_cause_fingerprints'])]
    degraded.sort(key=lambda row: (-int(row['impact_priority']), row['impact_label'].casefold()))
    sentences.extend(row['impact_label'] + ' access is degraded.' for row in degraded)
    if sentences:
        return sentences[:3]
    if state == 'healthy':
        return ['The monitored high impact services are still reachable.']
    return ['Service impact is still being checked.']

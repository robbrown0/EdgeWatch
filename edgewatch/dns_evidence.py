"""TTL-aware DNS evidence collection for EdgeWatch R9.

The resolver records only hostname, address, TTL and timestamps. It does not
capture DNS payloads beyond the fields needed to parse A, AAAA and CNAME data.
"""

from __future__ import annotations

import ipaddress
import secrets
import socket
import struct
import time
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

from .flow_intelligence import address_family, normalize_ip
from .flow_storage import FlowStorage

TYPE_A = 1
TYPE_CNAME = 5
TYPE_AAAA = 28
CLASS_IN = 1
DNS_FAILURE_RETRY_SECONDS = 60


class DnsEvidenceError(RuntimeError):
    pass


def configured_nameservers(path: Path = Path("/etc/resolv.conf")) -> list[str]:
    result: list[str] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    for line in text.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            try:
                result.append(str(ipaddress.ip_address(parts[1].split("%", 1)[0])))
            except ValueError:
                continue
    return result[:4]


def _encode_name(hostname: str) -> bytes:
    labels = hostname.rstrip(".").split(".")
    encoded = bytearray()
    for label in labels:
        raw = label.encode("idna")
        if not raw or len(raw) > 63:
            raise DnsEvidenceError("Invalid DNS hostname")
        encoded.append(len(raw))
        encoded.extend(raw)
    encoded.append(0)
    return bytes(encoded)


def _decode_label(raw: bytes) -> str:
    """Decode a hostname label without accepting malformed wire data.

    DNS hostnames are carried as ASCII labels. Internationalized names appear
    on the wire as ASCII IDNA A-labels, normally beginning with ``xn--``.
    Python's IDNA codec intentionally supports only strict error handling, so
    malformed labels are converted to a bounded ``DnsEvidenceError`` instead
    of escaping into the collector cycle.
    """

    try:
        ascii_label = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise DnsEvidenceError("DNS label is not ASCII") from exc
    if not ascii_label or any(ord(character) < 33 or ord(character) > 126 for character in ascii_label):
        raise DnsEvidenceError("DNS label contains unsupported characters")
    if ascii_label.lower().startswith("xn--"):
        try:
            return ascii_label.encode("ascii").decode("idna")
        except UnicodeError as exc:
            raise DnsEvidenceError("DNS label contains invalid IDNA") from exc
    return ascii_label


def _read_name(packet: bytes, offset: int, *, depth: int = 0) -> tuple[str, int]:
    if depth > 16:
        raise DnsEvidenceError("DNS compression pointer depth exceeded")
    labels: list[str] = []
    while True:
        if offset >= len(packet):
            raise DnsEvidenceError("Truncated DNS name")
        length = packet[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                raise DnsEvidenceError("Truncated DNS pointer")
            pointer = ((length & 0x3F) << 8) | packet[offset + 1]
            pointed, _ = _read_name(packet, pointer, depth=depth + 1)
            labels.extend(pointed.split(".") if pointed else [])
            offset += 2
            break
        if length & 0xC0:
            raise DnsEvidenceError("Unsupported DNS label encoding")
        offset += 1
        if offset + length > len(packet):
            raise DnsEvidenceError("Truncated DNS label")
        labels.append(_decode_label(packet[offset : offset + length]))
        offset += length
    return ".".join(labels).lower().rstrip("."), offset


def build_query(hostname: str, query_type: int, transaction_id: int) -> bytes:
    header = struct.pack("!HHHHHH", transaction_id, 0x0100, 1, 0, 0, 0)
    return header + _encode_name(hostname) + struct.pack("!HH", query_type, CLASS_IN)


def parse_response(packet: bytes, transaction_id: int) -> list[dict[str, Any]]:
    if len(packet) < 12:
        raise DnsEvidenceError("DNS response is too short")
    response_id, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", packet[:12])
    if response_id != transaction_id:
        raise DnsEvidenceError("DNS transaction identifier mismatch")
    if not flags & 0x8000:
        raise DnsEvidenceError("DNS packet is not a response")
    rcode = flags & 0x000F
    if rcode != 0:
        raise DnsEvidenceError(f"DNS server returned rcode {rcode}")
    offset = 12
    for _ in range(qdcount):
        _name, offset = _read_name(packet, offset)
        if offset + 4 > len(packet):
            raise DnsEvidenceError("Truncated DNS question")
        offset += 4
    answers: list[dict[str, Any]] = []
    for _ in range(ancount):
        name, offset = _read_name(packet, offset)
        if offset + 10 > len(packet):
            raise DnsEvidenceError("Truncated DNS answer")
        rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        if offset + rdlength > len(packet):
            raise DnsEvidenceError("Truncated DNS record data")
        rdata_offset = offset
        rdata = packet[offset : offset + rdlength]
        offset += rdlength
        if rclass != CLASS_IN:
            continue
        if rtype == TYPE_A and rdlength == 4:
            value = socket.inet_ntop(socket.AF_INET, rdata)
        elif rtype == TYPE_AAAA and rdlength == 16:
            value = socket.inet_ntop(socket.AF_INET6, rdata)
        elif rtype == TYPE_CNAME:
            value, _ = _read_name(packet, rdata_offset)
        else:
            continue
        answers.append({"name": name, "type": rtype, "ttl": max(0, int(ttl)), "value": value})
    return answers


def query_dns(
    hostname: str,
    query_type: int,
    nameserver: str,
    *,
    timeout: float = 2.0,
    port: int = 53,
) -> list[dict[str, Any]]:
    try:
        normalized_server = str(ipaddress.ip_address(str(nameserver).split("%", 1)[0]))
    except ValueError as exc:
        raise DnsEvidenceError("Invalid DNS nameserver address") from exc
    port = int(port)
    if not 1 <= port <= 65535:
        raise DnsEvidenceError("Invalid DNS nameserver port")
    transaction_id = secrets.randbelow(65536)
    packet = build_query(hostname, query_type, transaction_id)
    family = socket.AF_INET6 if ":" in normalized_server else socket.AF_INET
    destination = (normalized_server, port, 0, 0) if family == socket.AF_INET6 else (normalized_server, port)
    with socket.socket(family, socket.SOCK_DGRAM) as client:
        client.settimeout(max(0.2, min(float(timeout), 5.0)))
        client.sendto(packet, destination)
        response, _peer = client.recvfrom(65535)
    return parse_response(response, transaction_id)


def resolve_hostname(
    hostname: str,
    *,
    nameservers: Sequence[str] | None = None,
    now: int | None = None,
    timeout: float = 2.0,
) -> list[dict[str, Any]]:
    now = int(now or time.time())
    normalized = str(hostname or "").strip().lower().rstrip(".")
    if not normalized or len(normalized) > 253:
        raise DnsEvidenceError("Invalid DNS hostname")
    servers = list(nameservers or configured_nameservers())
    rows: list[dict[str, Any]] = []
    errors: list[str] = []
    for query_type in (TYPE_A, TYPE_AAAA):
        answers: list[dict[str, Any]] = []
        for server in servers:
            try:
                answers = query_dns(normalized, query_type, server, timeout=timeout)
                break
            except (DnsEvidenceError, OSError, TimeoutError, ValueError) as exc:
                errors.append(str(exc)[:120])
        for answer in answers:
            if answer["type"] not in {TYPE_A, TYPE_AAAA}:
                continue
            address = normalize_ip(answer["value"])
            ttl = max(1, min(86400, int(answer["ttl"] or 0)))
            rows.append(
                {
                    "hostname": normalized,
                    "address": address,
                    "address_family": address_family(address),
                    "resolved_at": now,
                    "expires_at": now + ttl,
                    "ttl_seconds": ttl,
                    "source": "dns_udp",
                    "status": "ok",
                }
            )
    if rows:
        unique = {(row["hostname"], row["address"]): row for row in rows}
        return list(unique.values())
    # A controlled resolver fallback keeps collection working on hosts where the
    # configured resolver only accepts TCP or local stub behavior differs.
    try:
        addresses = {
            normalize_ip(item[4][0])
            for item in socket.getaddrinfo(normalized, 443, type=socket.SOCK_STREAM)
        }
    except (OSError, ValueError) as exc:
        raise DnsEvidenceError("; ".join(errors[-3:] + [str(exc)[:120]]) or "DNS resolution failed") from exc
    ttl = 60
    return [
        {
            "hostname": normalized,
            "address": address,
            "address_family": address_family(address),
            "resolved_at": now,
            "expires_at": now + ttl,
            "ttl_seconds": ttl,
            "source": "system_resolver_fallback",
            "status": "ok",
        }
        for address in sorted(addresses)
    ]


class DnsEvidenceResolver:
    def __init__(
        self,
        storage: FlowStorage,
        *,
        timeout: float = 2.0,
        failure_retry_seconds: int = DNS_FAILURE_RETRY_SECONDS,
    ) -> None:
        self.storage = storage
        self.timeout = timeout
        self.failure_retry_seconds = max(5, min(int(failure_retry_seconds), 3600))
        self.last_errors: dict[str, str] = {}
        self.retry_after: dict[str, int] = {}

    def refresh(self, hostnames: Iterable[str], *, now: int | None = None) -> list[dict[str, Any]]:
        now = int(now or time.time())
        refreshed: list[dict[str, Any]] = []
        for hostname in sorted({str(item).strip().lower().rstrip(".") for item in hostnames if str(item).strip()}):
            try:
                current = self._current_for_hostname(hostname, now=now)
                if current:
                    refreshed.extend(current)
                    self.last_errors.pop(hostname, None)
                    self.retry_after.pop(hostname, None)
                    continue
                if self.retry_after.get(hostname, 0) > now:
                    continue
                rows = resolve_hostname(hostname, now=now, timeout=self.timeout)
                self.storage.upsert_dns_evidence(rows)
                refreshed.extend(rows)
                self.last_errors.pop(hostname, None)
                self.retry_after.pop(hostname, None)
            except Exception as exc:  # DNS is optional evidence and must not stop flow collection.
                reason = str(exc).strip() or type(exc).__name__
                self.last_errors[hostname] = f"{type(exc).__name__}: {reason}"[:240]
                self.retry_after[hostname] = now + self.failure_retry_seconds
        return refreshed

    def status(self, *, now: int | None = None) -> dict[str, Any]:
        now = int(now or time.time())
        return {
            "failure_count": len(self.last_errors),
            "failures": {
                hostname: {
                    "reason": reason,
                    "retry_after": int(self.retry_after.get(hostname, 0)),
                    "retry_in_seconds": max(0, int(self.retry_after.get(hostname, 0)) - now),
                }
                for hostname, reason in sorted(self.last_errors.items())
            },
        }

    def _current_for_hostname(self, hostname: str, *, now: int) -> list[dict[str, Any]]:
        with self.storage.connect(readonly=True) as connection:
            rows = connection.execute(
                "SELECT hostname,address,address_family,resolved_at,expires_at,ttl_seconds,source,status "
                "FROM dns_evidence WHERE hostname=? AND expires_at>? AND status='ok' ORDER BY address",
                (hostname, now),
            ).fetchall()
        return [{**dict(row), "current": True} for row in rows]

    def evidence_for_address(self, address: str, *, now: int | None = None) -> list[dict[str, Any]]:
        return self.storage.dns_for_address(address, now=now)

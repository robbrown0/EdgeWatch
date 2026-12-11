"""Read-only Arrify playback and same-origin artwork proxy."""
import asyncio
import hashlib
import http.client
import ipaddress
import json
import math
import os
import socket
import ssl
import time
from collections import OrderedDict
from contextlib import asynccontextmanager
from datetime import timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urljoin, urlsplit

from fastapi.responses import Response

POLL = 5
TIMEOUT = 10
ART_LIMIT = 4 * 1024 * 1024


class UpstreamError(Exception):
    def __init__(self, status, retry_after=0):
        self.status = status
        self.retry_after = retry_after


def retry_delay(value):
    try:
        return max(0, int(value))
    except (ValueError, TypeError):
        try:
            date = parsedate_to_datetime(value)
            return max(0, (date.replace(tzinfo=date.tzinfo or timezone.utc)).timestamp() - time.time())
        except (TypeError, ValueError, OverflowError):
            return 0


def fetch(url, token, limit, external=False):
    """GET only. Pin the resolved address; retain TLS hostname verification. Never follow redirects."""
    address = urlsplit(url)
    if address.scheme != "https" or not address.hostname or address.username is not None or address.password is not None:
        raise ValueError("Invalid HTTPS endpoint")
    port = address.port or 443
    if external and port != 443:
        raise ValueError("Invalid artwork port")
    results = socket.getaddrinfo(address.hostname, port, type=socket.SOCK_STREAM)
    if external and any(not ipaddress.ip_address(row[4][0]).is_global for row in results):
        raise ValueError("Non-public artwork address")
    deadline = time.monotonic() + TIMEOUT
    conn = http.client.HTTPSConnection(address.hostname, port, timeout=TIMEOUT)
    try:
        for family, kind, proto, _, endpoint in results:
            raw = socket.socket(family, kind, proto)
            try:
                raw.settimeout(max(.01, deadline - time.monotonic()))
                raw.connect(endpoint)
                conn.sock = ssl.create_default_context().wrap_socket(raw, server_hostname=address.hostname)
                break
            except OSError:
                raw.close()
                if time.monotonic() >= deadline:
                    raise
        else:
            raise ConnectionError("Upstream unavailable")
        headers = {"Authorization": "Bearer " + token} if token else {}
        path = address.path or "/"
        conn.request("GET", path + ("?" + address.query if address.query else ""), headers=headers)
        res = conn.getresponse()
        if res.status != 200:
            raise UpstreamError(res.status, retry_delay(res.getheader("Retry-After")))
        body = bytearray()
        while len(body) <= limit:
            if time.monotonic() >= deadline:
                raise TimeoutError()
            chunk = res.read1(min(65536, limit + 1 - len(body)))
            if not chunk:
                return bytes(body), res.headers.get_content_type()
            body.extend(chunk)
        raise ValueError("Upstream response too large")
    finally:
        conn.close()


def number(value):
    try:
        value = float(value or 0)
    except OverflowError as exc:
        raise ValueError("Invalid number") from exc
    if not math.isfinite(value):
        raise ValueError("Invalid number")
    return value


class Playback:
    def __init__(self, base, token, clock=time.monotonic, get=fetch):
        self.base = base.rstrip("/")
        self.token = token
        self.clock = clock
        self.get = get
        self.rows = []
        self.status = "waiting" if base and token else "unconfigured"
        self.delay = POLL
        self.cache = OrderedDict()
        self.art_lock = asyncio.Lock()
        self.art_retry = 0

    def replace(self, payload, started):
        server_time = number(payload["server_time"])
        if payload.get("schema_version") != 1 or not isinstance(payload["sessions"], list):
            raise ValueError("Unexpected snapshot")
        rows = []
        for item in payload["sessions"]:
            deadline = started + number(item["expires_at"]) - server_time
            if deadline <= self.clock():
                continue
            row = {k: str(item.get(k) or "") for k in (
                "session_id", "title", "creator", "album", "media_type", "device", "output", "state")}
            for key in ("client_ip", "client_ip_source", "encoding", "encoding_source",
                        "bitrate_kbps", "bitrate_source", "bandwidth_bps", "bandwidth_bytes",
                        "bandwidth_window_seconds", "bandwidth_scope", "client_type"):
                row[key] = item.get(key)
            user = item["user"]
            row.update(user_id=user["id"], display_name=user.get("display_name") or user.get("username") or "Listener",
                       playing=item.get("playing") is True,
                       position_seconds=max(0, number(item.get("position_seconds"))),
                       duration_seconds=max(0, number(item.get("duration_seconds"))))
            if not row["playing"] and row["state"] == "playing":
                row["state"] = "buffering"
            art = None
            url = item.get("cover_url")
            if isinstance(url, str) and url:
                auth = item.get("cover_requires_auth") is True
                try:
                    resolved = urljoin(self.base + "/", url) if auth else url
                    parsed = urlsplit(resolved)
                    origin = urlsplit(self.base)
                    same = (parsed.scheme, parsed.hostname, parsed.port or 443) == (origin.scheme, origin.hostname, origin.port or 443)
                    if parsed.scheme == "https" and parsed.hostname and parsed.username is None and parsed.password is None and (not auth or same):
                        art = (resolved, auth)
                except ValueError:
                    pass
            if art:
                identity = json.dumps([item.get("source"), item.get("media_id"), *art])
                row["cover_id"] = hashlib.sha256(identity.encode()).hexdigest()
            rows.append((deadline, row, art))
        self.rows = rows

    def snapshot(self):
        now = self.clock()
        return {"status": self.status, "sessions": [
            dict(row, fresh_seconds=end-now) for end, row, _ in self.rows if end > now]}

    async def poll(self):
        started = self.clock()
        try:
            body, _ = await asyncio.wait_for(asyncio.to_thread(
                self.get, self.base + "/api/v1/integrations/edgewatch/now-playing",
                self.token, 2 * 1024 * 1024), TIMEOUT)
            self.replace(json.loads(body), started)
            self.status, self.delay = "available", POLL
        except (asyncio.TimeoutError, UpstreamError, OSError, ValueError, KeyError, TypeError, http.client.HTTPException) as exc:
            denied = isinstance(exc, UpstreamError) and exc.status in (401, 403)
            self.status = "authentication failed" if denied else "unavailable"
            if denied:
                self.rows.clear()
            self.delay = max(min(300, self.delay * 2), getattr(exc, "retry_after", 0))
        return max(0, self.delay - (self.clock() - started)) if self.status == "available" else self.delay

    async def artwork(self, key):
        async with self.art_lock:
            now = self.clock()
            art = next((art for end, row, art in self.rows if end > now and row.get("cover_id") == key), None)
            if not art:
                return Response(status_code=404)
            cached = self.cache.get(key)
            if cached and cached[0] > now:
                return Response(cached[1], media_type=cached[2])
            if now < self.art_retry:
                return Response(status_code=204)
            url, auth = art
            try:
                body, mime = await asyncio.wait_for(asyncio.to_thread(
                    self.get, url, self.token if auth else None, ART_LIMIT, not auth), TIMEOUT)
                if not body or mime not in {"image/jpeg", "image/png", "image/webp", "image/gif", "image/avif"}:
                    return Response(status_code=204)
            except (asyncio.TimeoutError, UpstreamError, OSError, ValueError, http.client.HTTPException) as exc:
                if getattr(exc, "status", 0) in (429, 503):
                    self.art_retry = now + max(POLL, exc.retry_after)
                return Response(status_code=204)
            self.cache[key] = (now + 300, body, mime)
            self.cache.move_to_end(key)
            while len(self.cache) > 32:
                self.cache.popitem(last=False)
            return Response(body, media_type=mime)


    @classmethod
    def configured(cls):
        return cls(os.environ.get("ARRIFY_BASE_URL", ""), os.environ.get("ARRIFY_EDGEWATCH_TOKEN", ""))

    async def worker(self):
        while True:
            await asyncio.sleep(await self.poll())

    @asynccontextmanager
    async def lifespan(self, _app):
        task = asyncio.create_task(self.worker()) if self.status != "unconfigured" else None
        try:
            yield
        finally:
            if task:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    def register(self, app):
        app.add_api_route("/api/v1/arrify/now-playing", self.snapshot, methods=["GET"])
        app.add_api_route("/api/v1/arrify/artwork/{key}", self.artwork, methods=["GET"])

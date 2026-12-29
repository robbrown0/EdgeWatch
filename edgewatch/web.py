from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import sqlite3
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import __asset_cache_key__, __build__, __revision__, __version__, release_monitor
from .admin_client import AdminHelperError, request_admin_helper
from .arrify import Playback
from .auth import ADMIN_ROLE, VIEWER_ROLE, AuthContext, auth_context
from .config import load_config
from .control import ControlStorage
from .storage import Storage, read_json
from .voice import VoiceManager

PACKAGE_DIR = Path(__file__).resolve().parent
STATIC_DIR = PACKAGE_DIR / "static"


def _security_headers(response: Response) -> None:
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data: blob:; connect-src 'self'; worker-src 'self'; "
        "object-src 'none'; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"


class FindingAcknowledgementChange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fingerprint: str = Field(min_length=1, max_length=200)
    acknowledged: bool


class ProtectionPolicyChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rule_id: str = Field(min_length=1, max_length=120)
    enabled: bool
    threshold: int = Field(ge=1, le=1000)
    window_seconds: int = Field(ge=60, le=86400)
    block_seconds: int = Field(ge=60, le=31536000)


class ProtectionBlockChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ip: str = Field(min_length=3, max_length=64)
    block_seconds: int | None = Field(default=86400, ge=60, le=31536000)
    reason: str = Field(default="Administrator manual block", max_length=500)


class ProtectionAllowChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ip: str = Field(min_length=3, max_length=64)
    allow_seconds: int | None = Field(default=None, ge=60, le=31536000)
    reason: str = Field(default="Administrator override", max_length=500)


class ProtectionIpChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ip: str = Field(min_length=3, max_length=64)
    reason: str = Field(default="Administrator action", max_length=500)

class IntelligentBlockingConfigChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: str = Field(pattern="^(disabled|shadow|enforce)$")
    reputation_kill_switch: bool = False
    max_reputation_contribution: int = Field(default=30, ge=0, le=30)
    max_auto_block_seconds: int = Field(default=604800)
    max_evidence_age_seconds: int = Field(default=86400, ge=300, le=604800)
    require_corroboration: bool = True
    allow_delayed_extension: bool = True
    allow_30_day_blocks: bool = False


class LandingPageChange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hostname: str = Field(min_length=1, max_length=253)
    entra_redirect_confirmed: bool = False


class SecretRevealChange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=64)


class NotificationTestChange(BaseModel):
    model_config = ConfigDict(extra="forbid")


class DeviceAliasChange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    address: str = Field(min_length=3, max_length=64)
    canonical_name: str = Field(min_length=1, max_length=200)


class DeviceAliasRemoveChange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    address: str = Field(min_length=3, max_length=64)


class ReputationQueryChange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ip: str = Field(min_length=3, max_length=64)
    force: bool = False
    providers: list[str] | None = Field(default=None, max_length=4)


class AdminConfigChange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    site_toml: str = Field(max_length=65_536)
    secret_updates: dict[str, str] = Field(default_factory=dict)
    clear_secrets: list[str] = Field(default_factory=list, max_length=8)
    landing_page: LandingPageChange | None = None


def _allowed_origin_host(hostname: str, allowed_hosts: tuple[str, ...]) -> bool:
    normalized = hostname.lower().rstrip(".")
    for candidate in allowed_hosts:
        allowed = candidate.lower().split(":", 1)[0].rstrip(".")
        if allowed == "*" or normalized == allowed:
            return True
        if allowed.startswith("*.") and normalized.endswith(allowed[1:]):
            return True
    return False


def _validate_mutation_request(
    request: Request,
    allowed_hosts: tuple[str, ...],
    maximum_bytes: int = 4096,
) -> None:
    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type != "application/json":
        raise HTTPException(status_code=415, detail="Content-Type must be application/json")

    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > maximum_bytes:
                raise HTTPException(status_code=413, detail="Request body is too large")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid Content-Length") from exc

    origin = request.headers.get("origin", "").strip()
    if not origin:
        raise HTTPException(status_code=403, detail="Origin header is required")

    parsed = urlsplit(origin)
    hostname = parsed.hostname or ""
    if not hostname or not _allowed_origin_host(hostname, allowed_hosts):
        raise HTTPException(status_code=403, detail="Origin is not allowed")

    if parsed.scheme != "https" and hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise HTTPException(status_code=403, detail="HTTPS origin is required")


def _request_auth(request: Request) -> AuthContext:
    # oauth2-proxy maps the Entra roles claim to X-Auth-Request-Groups.
    # Caddy removes client-supplied copies before forward_auth repopulates them.
    try:
        return auth_context(request.headers)
    except ValueError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


def _authenticated_actor(request: Request) -> str:
    return _request_auth(request).actor


def _require_admin(request: Request) -> AuthContext:
    context = _request_auth(request)
    if context.role != ADMIN_ROLE:
        raise HTTPException(status_code=403, detail="EdgeWatch.Admin role is required")
    return context


def _identity_metadata(config: object, context: AuthContext | None = None) -> dict[str, object]:
    identity = getattr(config, "identity", None)

    def text(name: str, default: str = "", limit: int = 240) -> str:
        value = str(getattr(identity, name, default) or "").strip()
        return value[:limit]

    payload = {
        "provider": text("provider", "Microsoft Entra ID", 120),
        "directory_name": text("directory_name", limit=200),
        "tenant_id": text("tenant_id", limit=200),
        "application_name": text("application_name", "EdgeWatch", 200),
        "client_id": text("client_id", limit=200),
        "access_label": text(
            "access_label",
            "Assigned enterprise application user",
            240,
        ),
        "session_lifetime": text("session_lifetime", limit=120),
        "session_refresh": text("session_refresh", limit=120),
    }
    payload["accepted_roles"] = [ADMIN_ROLE, VIEWER_ROLE]
    payload["role"] = context.role if context else ""
    payload["is_admin"] = bool(context and context.role == ADMIN_ROLE)
    payload["configured"] = any(
        payload[key]
        for key in ("directory_name", "tenant_id", "client_id")
    )
    return payload


def _admin_helper_request(payload: dict[str, object], socket_path: str = "/run/edgewatch-admin.sock") -> dict[str, object]:
    try:
        return request_admin_helper(payload, socket_path)
    except AdminHelperError as exc:
        message = str(exc)
        status = 400 if message and "unavailable" not in message.lower() and "response is too large" not in message.lower() else 503
        raise HTTPException(status_code=status, detail=message or "Administrative helper is unavailable") from exc


def _transaction_payload(config: object, transaction_id: str) -> dict[str, object]:
    if not re.fullmatch(r"[0-9a-f]{32}", transaction_id):
        raise HTTPException(status_code=404, detail="Transaction not found")
    path = config.data_dir / "control" / "admin-transactions" / f"{transaction_id}.json"
    try:
        payload = read_json(path)
    except (FileNotFoundError, OSError, ValueError) as exc:
        raise HTTPException(status_code=404, detail="Transaction not found") from exc
    return payload


def _snapshot_insight(snapshot: dict[str, object], fingerprint: str) -> dict[str, object] | None:
    posture = snapshot.get("posture")
    if not isinstance(posture, dict):
        return None
    insights = posture.get("insights")
    if not isinstance(insights, list):
        return None
    for item in insights:
        if isinstance(item, dict) and str(item.get("fingerprint") or "") == fingerprint:
            return item
    return None


def create_app(config_path: str | None = None) -> FastAPI:
    path = config_path or os.environ.get("EDGEWATCH_CONFIG", "/etc/edgewatch/config.toml")
    config = load_config(path)
    storage = Storage(config.database_path)
    control = ControlStorage(config.data_dir / "control" / "edgewatch-control.db")
    control.initialize()
    artwork_dir = config.runtime_dir / "artwork"
    index_template = (STATIC_DIR / "index.html").read_text(encoding="utf-8")

    arrify = Playback.configured()
    try:
        voice = VoiceManager(config, control)
    except (OSError, sqlite3.Error):
        logging.getLogger('edgewatch.voice').error('Voice storage unavailable; dashboard will continue without calling')
        voice = None

    @asynccontextmanager
    async def lifespan(app):
        async with arrify.lifespan(app):
            if voice is None:
                yield
            else:
                async with voice.lifespan():
                    yield

    app = FastAPI(
        lifespan=lifespan,
        title="EdgeWatch",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    arrify.register(app)
    if voice is not None:
        voice.register(app, _require_admin)
    app.state.voice = voice
    release_monitor.register(app)
    app.state.config = config
    app.state.storage = storage
    app.state.control = control
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(config.allowed_hosts))
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.middleware("http")
    async def headers_and_request_policy(request: Request, call_next):
        path_name = request.url.path
        public_path = path_name == "/healthz" or path_name == "/favicon.svg" or path_name.startswith("/static/")
        mutations = {
            "/api/v1/finding-acknowledgements": ("finding-acknowledgement", 4096),
            "/api/v1/admin/config/validate": ("admin-config-validate", 131072),
            "/api/v1/admin/config/apply": ("admin-config-apply", 131072),
            "/api/v1/admin/secrets/reveal": ("admin-secret-reveal", 4096),
            "/api/v1/admin/notifications/test": ("admin-notification-test", 4096),
            "/api/v1/admin/voice/settings": ("admin-voice-settings", 4096),
            "/api/v1/admin/voice/test": ("admin-voice-test", 4096),
            "/api/v1/admin/voice/register": ("admin-voice-register", 4096),
            "/api/v1/admin/reputation/query": ("admin-reputation-query", 4096),
            "/api/v1/admin/reputation/diagnostics": ("admin-reputation-diagnostics", 2048),
            "/api/v1/admin/protection/policy": ("protection-policy", 4096),
            "/api/v1/admin/protection/block": ("protection-block", 4096),
            "/api/v1/admin/protection/allow": ("protection-allow", 4096),
            "/api/v1/admin/protection/unblock": ("protection-unblock", 4096),
            "/api/v1/admin/protection/exception/remove": ("protection-exception-remove", 4096),
            "/api/v1/admin/protection/intelligent/config": ("protection-intelligent-config-update", 4096),
            "/api/v1/admin/connections/device-alias": ("device-alias-set", 4096),
            "/api/v1/admin/connections/device-alias/remove": ("device-alias-remove", 4096),
        }
        mutation = mutations.get(path_name) if request.method == "POST" else None
        if request.method not in {"GET", "HEAD"} and mutation is None:
            response = JSONResponse({"detail": "Method not allowed"}, status_code=405)
        else:
            try:
                if not public_path:
                    _request_auth(request)
                if mutation is not None:
                    expected_action, maximum = mutation
                    if request.headers.get("x-edgewatch-action") != expected_action:
                        raise HTTPException(status_code=403, detail="Action header is required")
                    _validate_mutation_request(request, tuple(config.allowed_hosts), maximum)
                    body = await request.body()
                    if len(body) > maximum:
                        raise HTTPException(status_code=413, detail="Request body is too large")
            except HTTPException as exc:
                response = JSONResponse({"detail": exc.detail}, status_code=exc.status_code)
            else:
                response = await call_next(request)
        _security_headers(response)
        if request.url.path == "/api/v1/map/basemap.pmtiles":
            response.headers["Cache-Control"] = "private, max-age=86400"
        elif request.url.path == "/" or request.url.path.startswith("/api/") or request.url.path == "/healthz":
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.api_route("/", methods=["GET", "HEAD"], include_in_schema=False)
    async def index() -> Response:
        rendered = (
            index_template
            .replace("__EDGEWATCH_VERSION__", __version__)
            .replace("__EDGEWATCH_REVISION__", __revision__)
            .replace("__EDGEWATCH_BUILD__", __build__)
            .replace("__EDGEWATCH_ASSET_CACHE_KEY__", __asset_cache_key__)
        )
        return Response(rendered, media_type="text/html")

    @app.api_route("/favicon.svg", methods=["GET", "HEAD"], include_in_schema=False)
    async def favicon() -> FileResponse:
        return FileResponse(STATIC_DIR / "favicon.svg", media_type="image/svg+xml")

    @app.api_route(
        "/api/v1/plex/artwork/{key}",
        methods=["GET", "HEAD"],
        include_in_schema=False,
    )
    async def plex_artwork(
        key: str,
    ) -> FileResponse:
        if not re.fullmatch(
            (
                r"[0-9a-f]{64}"
                r"\.(jpg|jpeg|png|webp|gif|avif)"
            ),
            key,
        ):
            raise HTTPException(
                status_code=404,
                detail="Artwork not found",
            )

        artwork_path = artwork_dir / key

        if not artwork_path.is_file():
            raise HTTPException(
                status_code=404,
                detail="Artwork not found",
            )

        media_types = {
            ".jpg": "image/jpeg",
            ".jpeg": "image/jpeg",
            ".png": "image/png",
            ".webp": "image/webp",
            ".gif": "image/gif",
            ".avif": "image/avif",
        }

        return FileResponse(
            artwork_path,
            media_type=media_types[
                artwork_path.suffix.lower()
            ],
            headers={
                "Cache-Control": (
                    "private, max-age=86400, immutable"
                ),
            },
        )

    @app.api_route("/api/v1/map/status", methods=["GET", "HEAD"], include_in_schema=False)
    async def map_status() -> JSONResponse:
        vendor_dir = STATIC_DIR / "vendor"
        map_dir = STATIC_DIR / "maps"
        archive = map_dir / "edgewatch.pmtiles"
        required_files = {
            "maplibre": vendor_dir / "maplibre-gl-csp.js",
            "worker": vendor_dir / "maplibre-gl-csp-worker.js",
            "maplibre_css": vendor_dir / "maplibre-gl.css",
            "pmtiles": vendor_dir / "pmtiles.js",
            "basemaps": vendor_dir / "basemaps.js",
            "sprite_json": map_dir / "sprites" / "v4" / "dark.json",
            "sprite_png": map_dir / "sprites" / "v4" / "dark.png",
            "sprite_2x_json": map_dir / "sprites" / "v4" / "dark@2x.json",
            "sprite_2x_png": map_dir / "sprites" / "v4" / "dark@2x.png",
            "font_regular": map_dir / "fonts" / "Noto Sans Regular" / "0-255.pbf",
            "font_medium": map_dir / "fonts" / "Noto Sans Medium" / "0-255.pbf",
            "archive": archive,
        }
        files = {
            name: {
                "available": path.is_file(),
                "size_bytes": path.stat().st_size if path.is_file() else 0,
            }
            for name, path in required_files.items()
        }
        fonts_ready = files["font_regular"]["available"] and files["font_medium"]["available"]
        archive_ready = files["archive"]["available"] and files["archive"]["size_bytes"] >= 127
        ready = (
            all(item["available"] for name, item in files.items() if name != "archive")
            and archive_ready
            and fonts_ready
        )
        return JSONResponse(
            {
                "ready": ready,
                "fonts_available": fonts_ready,
                "files": files,
                "archive_url": "/api/v1/map/basemap.pmtiles",
                "library": "MapLibre GL JS",
                "tile_format": "PMTiles",
            }
        )

    @app.api_route(
        "/api/v1/map/basemap.pmtiles",
        methods=["GET", "HEAD"],
        include_in_schema=False,
    )
    async def map_basemap() -> FileResponse:
        archive = STATIC_DIR / "maps" / "edgewatch.pmtiles"
        if not archive.is_file():
            raise HTTPException(status_code=404, detail="Local basemap is not installed")
        return FileResponse(
            archive,
            media_type="application/vnd.pmtiles",
            headers={
                "Cache-Control": "private, max-age=86400",
                "Accept-Ranges": "bytes",
            },
        )

    @app.api_route("/healthz", methods=["GET", "HEAD"], include_in_schema=False)
    async def healthz() -> JSONResponse:
        snapshot_exists = config.snapshot_path.exists()
        snapshot_age = None
        if snapshot_exists:
            snapshot_age = max(0, int(time.time() - config.snapshot_path.stat().st_mtime))
        healthy = snapshot_exists and snapshot_age is not None and snapshot_age <= config.sample_interval_seconds * 5
        return JSONResponse(
            {
                "status": "ok" if healthy else "degraded",
                "version": __version__,
                "revision": __revision__,
                "build": __build__,
                "asset_cache_key": __asset_cache_key__,
                "snapshot_exists": snapshot_exists,
                "snapshot_age_seconds": snapshot_age,
            },
            status_code=200 if healthy else 503,
        )

    @app.api_route("/api/v1/identity", methods=["GET", "HEAD"], include_in_schema=False)
    async def identity_metadata(request: Request) -> JSONResponse:
        context = _request_auth(request)
        return JSONResponse(_identity_metadata(config, context))


    @app.get("/api/v1/viewer/summary", include_in_schema=False)
    async def viewer_summary(
        request: Request,
        scope: str = Query(default="active", pattern="^(active|recent)$"),
        connection_limit: int = Query(default=75, ge=1, le=75),
        activity_limit: int = Query(default=12, ge=1, le=25),
    ) -> JSONResponse:
        _request_auth(request)
        payload = await asyncio.to_thread(
            _admin_helper_request,
            {
                "action": "viewer-summary",
                "scope": scope,
                "connection_limit": connection_limit,
                "activity_limit": activity_limit,
            },
        )
        return JSONResponse(payload)

    @app.get("/api/v1/viewer/connections/{connection_id}", include_in_schema=False)
    async def viewer_connection_detail(connection_id: str, request: Request) -> JSONResponse:
        _request_auth(request)
        if not re.fullmatch(r"conn_[0-9a-f]{20}", connection_id):
            raise HTTPException(status_code=404, detail="Connection not found")
        payload = await asyncio.to_thread(
            _admin_helper_request,
            {"action": "viewer-connection-detail", "connection_id": connection_id},
        )
        return JSONResponse(payload)

    @app.get("/api/v1/viewer/protection/records/{kind}", include_in_schema=False)
    async def viewer_protection_records(request: Request, kind: str, before: int = Query(default=0, ge=0)) -> JSONResponse:
        _request_auth(request)
        if kind not in {"active", "day", "assisted"}:
            raise HTTPException(status_code=404, detail="Unknown record group")
        payload = await asyncio.to_thread(_admin_helper_request, {
            "action": "viewer-protection-records", "kind": kind, "before": before,
        })
        return JSONResponse(payload)

    @app.get("/api/v1/viewer/protection/activity", include_in_schema=False)
    async def viewer_protection_activity(
        request: Request,
        limit: int = Query(default=12, ge=1, le=50),
        cursor: str | None = Query(default=None, min_length=1, max_length=32),
    ) -> JSONResponse:
        _request_auth(request)
        payload = await asyncio.to_thread(
            _admin_helper_request,
            {"action": "viewer-protection-activity", "limit": limit, "cursor": cursor},
        )
        return JSONResponse(payload)

    @app.api_route("/api/v1/admin/protection", methods=["GET", "HEAD"], include_in_schema=False)
    async def protection_status(request: Request) -> JSONResponse:
        _require_admin(request)
        payload = await asyncio.to_thread(_admin_helper_request, {"action": "protection-status"})
        return JSONResponse(payload)

    @app.post("/api/v1/admin/protection/policy", include_in_schema=False)
    async def protection_policy(change: ProtectionPolicyChange, request: Request) -> JSONResponse:
        context = _require_admin(request)
        payload = change.model_dump()
        payload.update({"action": "protection-policy", "actor": context.actor})
        return JSONResponse(await asyncio.to_thread(_admin_helper_request, payload))

    @app.post("/api/v1/admin/protection/block", include_in_schema=False)
    async def protection_block(change: ProtectionBlockChange, request: Request) -> JSONResponse:
        context = _require_admin(request)
        payload = change.model_dump()
        payload.update({"action": "protection-block", "actor": context.actor})
        return JSONResponse(await asyncio.to_thread(_admin_helper_request, payload))

    @app.post("/api/v1/admin/protection/allow", include_in_schema=False)
    async def protection_allow(change: ProtectionAllowChange, request: Request) -> JSONResponse:
        context = _require_admin(request)
        payload = change.model_dump()
        payload.update({"action": "protection-allow", "actor": context.actor})
        return JSONResponse(await asyncio.to_thread(_admin_helper_request, payload))

    @app.post("/api/v1/admin/protection/unblock", include_in_schema=False)
    async def protection_unblock(change: ProtectionIpChange, request: Request) -> JSONResponse:
        context = _require_admin(request)
        payload = change.model_dump()
        payload.update({"action": "protection-unblock", "actor": context.actor})
        return JSONResponse(await asyncio.to_thread(_admin_helper_request, payload))

    @app.post("/api/v1/admin/protection/exception/remove", include_in_schema=False)
    async def protection_exception_remove(change: ProtectionIpChange, request: Request) -> JSONResponse:
        context = _require_admin(request)
        payload = change.model_dump()
        payload.update({"action": "protection-exception-remove", "actor": context.actor})
        return JSONResponse(await asyncio.to_thread(_admin_helper_request, payload))

    @app.api_route("/api/v1/admin/protection/intelligent/config", methods=["GET", "HEAD"], include_in_schema=False)
    async def intelligent_config(request: Request) -> JSONResponse:
        _require_admin(request)
        return JSONResponse(await asyncio.to_thread(_admin_helper_request, {"action": "protection-intelligent-config"}))

    @app.post("/api/v1/admin/protection/intelligent/config", include_in_schema=False)
    async def intelligent_config_update(change: IntelligentBlockingConfigChange, request: Request) -> JSONResponse:
        context = _require_admin(request)
        payload = change.model_dump()
        payload.update({"action": "protection-intelligent-config-update", "actor": context.actor})
        return JSONResponse(await asyncio.to_thread(_admin_helper_request, payload))

    @app.get("/api/v1/admin/protection/intelligent/decisions", include_in_schema=False)
    async def intelligent_decisions(request: Request, limit: int = Query(default=50, ge=1, le=100), before: int | None = Query(default=None, ge=1), mode: str | None = None, actual_action: str | None = None, result: str | None = None) -> JSONResponse:
        _require_admin(request)
        filters = {key: value for key, value in {"mode": mode, "actual_action": actual_action, "result": result}.items() if value is not None}
        payload = {"action": "protection-intelligent-decisions", "limit": limit, "before": before, "filters": filters}
        return JSONResponse(await asyncio.to_thread(_admin_helper_request, payload))

    @app.get("/api/v1/admin/protection/intelligent/decisions/{decision_id}", include_in_schema=False)
    async def intelligent_decision_detail(decision_id: str, request: Request) -> JSONResponse:
        _require_admin(request)
        if not re.fullmatch(r"[0-9a-f]{32}", decision_id):
            raise HTTPException(status_code=400, detail="Invalid decision identifier")
        return JSONResponse(await asyncio.to_thread(_admin_helper_request, {"action": "protection-intelligent-decision-detail", "decision_id": decision_id}))

    @app.get("/api/v1/admin/protection/blocks/{ip}/detail", include_in_schema=False)
    async def protection_block_detail(ip: str, request: Request) -> JSONResponse:
        _require_admin(request)
        if len(ip) > 64:
            raise HTTPException(status_code=400, detail="Invalid IP address")
        return JSONResponse(await asyncio.to_thread(_admin_helper_request, {"action": "protection-block-detail", "ip": ip}))

    @app.api_route("/api/v1/admin/config", methods=["GET", "HEAD"], include_in_schema=False)
    async def admin_config(request: Request) -> JSONResponse:
        _require_admin(request)
        payload = await asyncio.to_thread(_admin_helper_request, {"action": "status"})
        return JSONResponse(payload)

    @app.post("/api/v1/admin/secrets/reveal", include_in_schema=False)
    async def admin_secret_reveal(change: SecretRevealChange, request: Request) -> JSONResponse:
        context = _require_admin(request)
        payload = await asyncio.to_thread(
            _admin_helper_request,
            {"action": "secret-reveal", "name": change.name, "actor": context.actor},
        )
        return JSONResponse(payload)

    @app.post("/api/v1/admin/notifications/test", include_in_schema=False)
    async def admin_notification_test(
        _change: NotificationTestChange,
        request: Request,
    ) -> JSONResponse:
        context = _require_admin(request)
        payload = await asyncio.to_thread(
            _admin_helper_request,
            {"action": "notification-test", "actor": context.actor},
        )
        return JSONResponse(payload)

    @app.api_route(
        "/api/v1/admin/connections/diagnostics",
        methods=["GET", "HEAD"],
        include_in_schema=False,
    )
    async def admin_connection_diagnostics(request: Request) -> JSONResponse:
        _require_admin(request)
        payload = await asyncio.to_thread(
            _admin_helper_request, {"action": "connection-diagnostics"}
        )
        return JSONResponse(payload)

    @app.get("/api/v1/admin/connections/query", include_in_schema=False)
    async def admin_connection_query(
        request: Request,
        remote_ip: str | None = Query(default=None, max_length=64),
        local_ip: str | None = Query(default=None, max_length=64),
        flow_id: str | None = Query(default=None, max_length=80),
        device: str | None = Query(default=None, max_length=240),
        process: str | None = Query(default=None, max_length=240),
        systemd_unit: str | None = Query(default=None, max_length=240),
        container: str | None = Query(default=None, max_length=240),
        vpn_peer: str | None = Query(default=None, max_length=240),
        provider: str | None = Query(default=None, max_length=240),
        service_family: str | None = Query(default=None, max_length=240),
        interface: str | None = Query(default=None, max_length=64),
        origin_type: str | None = Query(default=None, pattern="^(local_process|forwarded_client|reverse_proxy_client|container_or_namespace|observed_network_flow|origin_unknown)$"),
        active_only: bool = Query(default=False),
        limit: int = Query(default=25, ge=1, le=50),
        cursor: str | None = Query(default=None, max_length=1024),
    ) -> JSONResponse:
        _require_admin(request)
        filters = {
            key: value
            for key, value in {
                "remote_ip": remote_ip, "local_ip": local_ip, "flow_id": flow_id,
                "device": device, "process": process, "systemd_unit": systemd_unit,
                "container": container, "vpn_peer": vpn_peer, "provider": provider,
                "service_family": service_family, "interface": interface, "origin_type": origin_type,
            }.items()
            if value
        }
        payload = await asyncio.to_thread(
            _admin_helper_request,
            {
                "action": "connection-query",
                "filters": filters,
                "active_only": active_only,
                "limit": limit,
                "cursor": cursor or "",
            },
        )
        return JSONResponse(payload)

    @app.post("/api/v1/admin/connections/device-alias", include_in_schema=False)
    async def admin_device_alias(change: DeviceAliasChange, request: Request) -> JSONResponse:
        context = _require_admin(request)
        payload = await asyncio.to_thread(
            _admin_helper_request,
            {"action": "device-alias-set", "address": change.address, "canonical_name": change.canonical_name, "actor": context.actor},
        )
        return JSONResponse(payload)

    @app.post("/api/v1/admin/connections/device-alias/remove", include_in_schema=False)
    async def admin_device_alias_remove(change: DeviceAliasRemoveChange, request: Request) -> JSONResponse:
        context = _require_admin(request)
        payload = await asyncio.to_thread(
            _admin_helper_request,
            {"action": "device-alias-remove", "address": change.address, "actor": context.actor},
        )
        return JSONResponse(payload)

    @app.api_route(
        "/api/v1/admin/reputation",
        methods=["GET", "HEAD"],
        include_in_schema=False,
    )
    async def admin_reputation(request: Request) -> JSONResponse:
        _require_admin(request)
        payload = await asyncio.to_thread(
            _admin_helper_request,
            {"action": "reputation-status"},
        )
        return JSONResponse(payload)

    @app.api_route(
        "/api/v1/admin/reputation/diagnostics",
        methods=["GET", "HEAD"],
        include_in_schema=False,
    )
    async def admin_reputation_diagnostics(request: Request) -> JSONResponse:
        _require_admin(request)
        payload = await asyncio.to_thread(
            _admin_helper_request,
            {"action": "reputation-diagnostics"},
        )
        return JSONResponse(payload)

    @app.get("/api/v1/admin/reputation/activity", include_in_schema=False)
    async def admin_reputation_activity(
        request: Request,
        after_id: int = Query(default=0, ge=0),
        limit: int = Query(default=50, ge=1, le=50),
        direction: list[str] | None = Query(default=None),
        address_family: list[str] | None = Query(default=None),
        observation_source: list[str] | None = Query(default=None),
        service: list[str] | None = Query(default=None),
        provider: list[str] | None = Query(default=None),
        verdict: list[str] | None = Query(default=None),
        provider_state: list[str] | None = Query(default=None),
        enforcement_eligible: list[str] | None = Query(default=None),
    ) -> JSONResponse:
        _require_admin(request)
        filters = {
            key: value
            for key, value in {
                "direction": direction,
                "address_family": address_family,
                "observation_source": observation_source,
                "service": service,
                "provider": provider,
                "verdict": verdict,
                "provider_state": provider_state,
                "enforcement_eligible": enforcement_eligible,
            }.items()
            if value
        }
        payload = await asyncio.to_thread(
            _admin_helper_request,
            {
                "action": "reputation-activity",
                "after_id": after_id,
                "limit": limit,
                "filters": filters,
            },
        )
        return JSONResponse(payload)

    @app.get("/api/v1/admin/reputation/ip/{ip}/detail", include_in_schema=False)
    async def admin_reputation_ip_detail(ip: str, request: Request) -> JSONResponse:
        _require_admin(request)
        if len(ip) > 64:
            raise HTTPException(status_code=400, detail="Invalid IP address")
        payload = await asyncio.to_thread(
            _admin_helper_request,
            {"action": "reputation-ip-detail", "ip": ip},
        )
        return JSONResponse(payload)

    @app.get("/api/v1/admin/reputation/ip/{ip}/timeline", include_in_schema=False)
    async def admin_reputation_ip_timeline(
        ip: str,
        request: Request,
        limit: int = Query(default=100, ge=1, le=250),
    ) -> JSONResponse:
        _require_admin(request)
        if len(ip) > 64:
            raise HTTPException(status_code=400, detail="Invalid IP address")
        payload = await asyncio.to_thread(
            _admin_helper_request,
            {"action": "reputation-ip-timeline", "ip": ip, "limit": limit},
        )
        return JSONResponse(payload)

    @app.get("/api/v1/admin/reputation/provider-health", include_in_schema=False)
    async def admin_reputation_provider_health(request: Request) -> JSONResponse:
        _require_admin(request)
        payload = await asyncio.to_thread(
            _admin_helper_request,
            {"action": "reputation-provider-health"},
        )
        return JSONResponse(payload)

    @app.get("/api/v1/admin/reputation/filters", include_in_schema=False)
    async def admin_reputation_filters(request: Request) -> JSONResponse:
        _require_admin(request)
        payload = await asyncio.to_thread(
            _admin_helper_request,
            {"action": "reputation-filter-values"},
        )
        return JSONResponse(payload)

    @app.post("/api/v1/admin/reputation/query", include_in_schema=False)
    async def admin_reputation_query(
        change: ReputationQueryChange,
        request: Request,
    ) -> JSONResponse:
        context = _require_admin(request)
        payload = change.model_dump()
        payload.update({"action": "reputation-query", "actor": context.actor})
        return JSONResponse(await asyncio.to_thread(_admin_helper_request, payload))

    @app.post("/api/v1/admin/config/validate", include_in_schema=False)
    async def admin_config_validate(change: AdminConfigChange, request: Request) -> JSONResponse:
        _require_admin(request)
        payload = await asyncio.to_thread(
            _admin_helper_request,
            {
                "action": "validate",
                "site_toml": change.site_toml,
                "secret_updates": change.secret_updates,
                "clear_secrets": change.clear_secrets,
                "landing_page": change.landing_page.model_dump() if change.landing_page else None,
            },
        )
        return JSONResponse(payload)

    @app.post("/api/v1/admin/config/apply", include_in_schema=False)
    async def admin_config_apply(change: AdminConfigChange, request: Request) -> JSONResponse:
        context = _require_admin(request)
        payload = await asyncio.to_thread(
            _admin_helper_request,
            {
                "action": "apply",
                "site_toml": change.site_toml,
                "secret_updates": change.secret_updates,
                "clear_secrets": change.clear_secrets,
                "landing_page": change.landing_page.model_dump() if change.landing_page else None,
                "origin_host": request.url.hostname or "",
                "actor": context.actor,
            },
        )
        return JSONResponse(payload)

    @app.api_route("/api/v1/admin/transactions/{transaction_id}", methods=["GET", "HEAD"], include_in_schema=False)
    async def admin_transaction(transaction_id: str, request: Request) -> JSONResponse:
        _require_admin(request)
        return JSONResponse(_transaction_payload(config, transaction_id))

    @app.api_route("/api/v1/snapshot", methods=["GET", "HEAD"], include_in_schema=False)
    async def snapshot() -> JSONResponse:
        try:
            payload = read_json(config.snapshot_path)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=503, detail="Collector snapshot is not ready") from exc
        except (OSError, ValueError) as exc:
            raise HTTPException(status_code=503, detail="Collector snapshot is unavailable") from exc
        return JSONResponse(payload)

    @app.get("/api/v1/live", include_in_schema=False)
    async def live(request: Request) -> StreamingResponse:
        async def stream():
            last_mtime = -1.0
            last_keepalive = 0.0
            while True:
                if await request.is_disconnected():
                    break
                try:
                    mtime = config.snapshot_path.stat().st_mtime
                    if mtime != last_mtime:
                        payload = read_json(config.snapshot_path)
                        encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
                        yield f"event: snapshot\ndata: {encoded}\n\n"
                        last_mtime = mtime
                        last_keepalive = time.monotonic()
                    elif time.monotonic() - last_keepalive >= 15:
                        yield ": keepalive\n\n"
                        last_keepalive = time.monotonic()
                except FileNotFoundError:
                    if time.monotonic() - last_keepalive >= 5:
                        yield "event: waiting\ndata: {}\n\n"
                        last_keepalive = time.monotonic()
                except (OSError, ValueError):
                    yield "event: degraded\ndata: {}\n\n"
                await asyncio.sleep(1.0)

        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache, no-store",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @app.post("/api/v1/finding-acknowledgements", include_in_schema=False)
    async def change_finding_acknowledgement(
        change: FindingAcknowledgementChange,
        request: Request,
    ) -> JSONResponse:
        fingerprint = change.fingerprint.strip()
        if (
            not fingerprint
            or any(ord(character) < 32 for character in fingerprint)
            or "/" in fingerprint
            or "\\" in fingerprint
        ):
            raise HTTPException(status_code=400, detail="Finding fingerprint is invalid")

        actor = _authenticated_actor(request)
        now_epoch = int(time.time())

        if change.acknowledged:
            try:
                payload = read_json(config.snapshot_path)
            except (FileNotFoundError, OSError, ValueError) as exc:
                raise HTTPException(
                    status_code=503,
                    detail="Collector snapshot is unavailable",
                ) from exc
            insight = _snapshot_insight(payload, fingerprint)
            if insight is None:
                raise HTTPException(status_code=404, detail="Active finding was not found")

            try:
                acknowledgement, changed = await asyncio.to_thread(
                    control.acknowledge,
                    fingerprint=fingerprint,
                    title=str(insight.get("title") or "Finding"),
                    category=str(insight.get("category") or "General"),
                    severity=str(insight.get("severity") or "info"),
                    actor=actor,
                    now_epoch=now_epoch,
                )
            except Exception as exc:
                raise HTTPException(
                    status_code=503,
                    detail="Finding control database is unavailable",
                ) from exc
        else:
            try:
                acknowledgement, changed = await asyncio.to_thread(
                    control.resume,
                    fingerprint=fingerprint,
                    actor=actor,
                    now_epoch=now_epoch,
                )
            except Exception as exc:
                raise HTTPException(
                    status_code=503,
                    detail="Finding control database is unavailable",
                ) from exc
            if acknowledgement is None:
                acknowledgement = {
                    "fingerprint": fingerprint,
                    "active": False,
                    "resumed_at": now_epoch,
                    "resumed_by": actor,
                }

        return JSONResponse(
            {
                "changed": changed,
                "acknowledgement": acknowledgement,
            }
        )

    @app.api_route("/api/v1/history", methods=["GET", "HEAD"], include_in_schema=False)
    async def history(
        minutes: int = Query(default=60, ge=5, le=10080),
        points: int = Query(default=1440, ge=60, le=5000),
    ) -> JSONResponse:
        since = int((datetime.now(timezone.utc) - timedelta(minutes=minutes)).timestamp())
        limit = min(points, config.history_points_max)
        try:
            rows = storage.history(since, limit)
        except Exception as exc:
            raise HTTPException(status_code=503, detail="History database is unavailable") from exc
        return JSONResponse({"minutes": minutes, "points": rows})

    return app


def app_factory() -> FastAPI:
    return create_app()

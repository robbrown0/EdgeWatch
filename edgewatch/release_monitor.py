"""Optional read-only release monitor; disabled until a relay is configured."""
import asyncio
import http.client
import json
import os
from pathlib import Path
from time import monotonic

from fastapi.responses import FileResponse, Response


def read_snapshot():
    host = os.environ.get("EDGEWATCH_RELEASE_RELAY_HOST", "").strip()
    if not host:
        return b'{"updated":null,"error":"Release monitor is not configured","releases":[]}'
    port = int(os.environ.get("EDGEWATCH_RELEASE_RELAY_PORT", "8795"))
    source = os.environ.get("EDGEWATCH_RELEASE_SOURCE_ADDRESS", "").strip()
    connection = http.client.HTTPConnection(
        host, port, timeout=6, source_address=(source, 0) if source else None
    )
    try:
        connection.request("GET", "/api/status")
        response = connection.getresponse()
        if response.status == 504:
            raise TimeoutError()
        if response.status != 200:
            raise ValueError("Relay unavailable")
        limit = 4 * 1024 * 1024
        body = response.read(limit + 1)
        if len(body) > limit:
            raise ValueError("Oversized snapshot")
        data = json.loads(body)
        if not isinstance(data, dict) or not isinstance(data.get("releases"), list) or not {"updated", "error"} <= data.keys():
            raise ValueError("Invalid snapshot")
        return body
    finally:
        connection.close()


def register(app):
    lock = asyncio.Lock()
    next_fetch = 0
    result = None

    @app.get("/releases")
    async def release_page():
        return FileResponse(Path(__file__).with_name("releases.html"),
                            headers={"Cache-Control": "no-store"})

    @app.get("/api/v1/releases")
    async def release_snapshot():
        nonlocal next_fetch, result
        async with lock:
            if monotonic() >= next_fetch:
                try:
                    body = await asyncio.wait_for(asyncio.to_thread(read_snapshot), 9)
                    result = (200, body)
                except TimeoutError:
                    result = (504, b'{"error":"Release monitor timed out"}')
                except (OSError, ValueError, http.client.HTTPException, RecursionError):
                    result = (502, b'{"error":"Release monitor unavailable"}')
                next_fetch = monotonic() + (60 if result[0] == 200 else 10)
        return Response(result[1], status_code=result[0], media_type="application/json")

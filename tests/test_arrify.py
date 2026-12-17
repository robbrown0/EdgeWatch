import json
import unittest
from unittest.mock import Mock, patch

from edgewatch.arrify import Playback, UpstreamError, fetch


def session(user, kind, state, art=None, auth=True):
    return {"user": {"id": user, "display_name": f"Listener {user}"}, "session_id": str(user),
            "media_type": kind, "state": state, "playing": state == "playing", "source": "library",
            "media_id": str(user), "title": "Track", "creator": "Artist", "album": "Record",
            "device": "Phone", "output": "Headphones", "position_seconds": 17, "duration_seconds": 81,
            "expires_at": 1030, "cover_url": art, "cover_requires_auth": auth}


class ArrifyTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.clock = Mock(return_value=90)
        self.get = Mock()
        self.source = Playback("https://arrify.example", "test-only", self.clock, self.get)

    async def load(self, *items):
        packet = {"schema_version": 1, "server_time": 1000, "sessions": list(items)}
        self.get.return_value = json.dumps(packet).encode(), "application/json"
        await self.source.poll()
        return self.source.snapshot()["sessions"]

    async def test_multiple_users_and_replacement(self):
        music = session(1, "music", "playing")
        book = session(2, "audiobook", "paused")
        rows = await self.load(music, book, session(3, "music", "buffering"))
        self.assertEqual([(r["user_id"], r["media_type"], r["playing"], r["state"]) for r in rows],
                         [(1,"music",True,"playing"), (2,"audiobook",False,"paused"), (3,"music",False,"buffering")])
        music["playing"] = False
        self.assertEqual((await self.load(music))[0]["state"], "buffering")
        self.assertEqual(await self.load(), [])

    async def test_client_type_is_preserved_without_guessing_from_hardware(self):
        native = session(1, "music", "playing")
        web = session(2, "music", "playing")
        legacy = session(3, "music", "playing")
        for item in (native, web, legacy):
            item["device"] = "iPad"
        native["client_type"] = "ios"
        web["client_type"] = "web"
        rows = await self.load(native, web, legacy)
        self.assertEqual([row["client_type"] for row in rows], ["ios", "web", None])
        self.assertEqual([row["device"] for row in rows], ["iPad"] * 3)

    async def test_same_user_has_independent_native_and_alexa_sessions(self):
        native = session(1, "music", "playing")
        sonos = session(1, "music", "playing")
        sonos.update(session_id="alexa-bedroom", source="alexa", client_type="alexa",
                     device="Bedroom", output="Sonos")
        rows = await self.load(native, sonos)
        self.assertEqual([row["session_id"] for row in rows], ["1", "alexa-bedroom"])
        self.assertEqual(rows[1]["client_type"], "alexa")
        self.assertEqual(rows[1]["device"], "Bedroom")
        self.assertEqual(rows[1]["output"], "Sonos")

    async def test_expiry_and_backoff(self):
        await self.load(session(1, "music", "playing"))
        self.get.side_effect = UpstreamError(429, 40)
        self.assertEqual(await self.source.poll(), 40)
        self.assertEqual(self.source.snapshot()["status"], "unavailable")
        self.clock.return_value = 121
        self.assertEqual(self.source.snapshot()["sessions"], [])
        self.get.side_effect = ConnectionError()
        self.assertGreater(await self.source.poll(), 5)
        self.get.side_effect = None
        await self.load()
        self.assertEqual(self.source.delay, 5)

    async def test_auth_failure(self):
        await self.load(session(1, "music", "playing"))
        self.get.side_effect = UpstreamError(401)
        await self.source.poll()
        self.assertEqual(self.source.snapshot(), {"status":"authentication failed", "sessions":[]})

    async def test_cover_origin_cache_and_media_change(self):
        item = session(1, "music", "playing", "/art/1")
        key = (await self.load(item))[0]["cover_id"]
        self.get.reset_mock()
        self.get.return_value = b"art", "image/jpeg"
        self.assertEqual((await self.source.artwork(key)).body,b"art")
        await self.source.artwork(key)
        self.assertEqual(self.get.call_count,1)
        self.assertEqual(self.get.call_args.args[:2],("https://arrify.example/art/1","test-only"))
        item["media_id"] = "next"
        item["cover_url"] = "https://cdn.example/image"
        self.assertNotIn("cover_id",(await self.load(item))[0])
        self.assertEqual((await self.source.artwork(key)).status_code,404)
        item["cover_requires_auth"] = False
        new_key = (await self.load(item))[0]["cover_id"]
        self.get.return_value = b"art","image/png"
        await self.source.artwork(new_key)
        self.assertIsNone(self.get.call_args.args[1])
        self.assertTrue(self.get.call_args.args[-1])

    async def test_missing_failed_and_redirected_covers(self):
        self.assertNotIn("cover_id",(await self.load(session(1,"music","playing")))[0])
        key = (await self.load(session(1,"audiobook","playing","/cover")))[0]["cover_id"]
        for status in (204,404,302):
            self.get.side_effect = UpstreamError(status)
            self.assertEqual((await self.source.artwork(key)).status_code,204)
            self.assertEqual(len(self.source.snapshot()["sessions"]),1)

    def test_transport_refuses_private_external_address_and_redirects(self):
        with patch("edgewatch.arrify.socket.getaddrinfo",return_value=[(2,1,6,"",("127.0.0.1",443))]):
            with self.assertRaises(ValueError):
                fetch("https://cdn.example/image", None, 100, True)
            with patch("edgewatch.arrify.socket.socket"), patch("edgewatch.arrify.ssl.create_default_context"), \
                    patch("edgewatch.arrify.http.client.HTTPSConnection") as transport:
                conn = transport.return_value
                conn.getresponse.return_value.status = 302
                conn.getresponse.return_value.getheader.side_effect = lambda name: None
                with self.assertRaises(UpstreamError):
                    fetch("https://arrify.example/art","test-only",100)
                conn.request.assert_called_once_with("GET","/art",headers={"Authorization":"Bearer test-only"})

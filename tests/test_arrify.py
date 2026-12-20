import asyncio
import json
import threading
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

    async def test_native_sonos_groups_keep_their_source_and_expire_without_network_activity(self):
        phone = session(1, "music", "playing")
        speaker = dict(phone, session_id="sonos-bedroom-group", source="sonos", client_type="sonos",
                       device="Bedroom + 1", output="Sonos", client_ip="192.168.1.20",
                       client_ip_source="sonos_receiver", encoding="MP3", bandwidth_bps=None)
        rows = await self.load(phone, speaker)
        self.assertEqual(len(rows), 2)
        row = rows[1]
        self.assertEqual((row["source"], row["client_type"], row["device"]),
                         ("sonos", "sonos", "Bedroom + 1"))
        self.assertEqual(row["client_ip_source"], "sonos_receiver")
        self.assertTrue(row["playing"])
        self.assertIsNone(row["bandwidth_bps"])
        self.clock.return_value = 121
        self.assertEqual(self.source.snapshot()["sessions"], [])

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
        self.assertEqual(self.source.snapshot()["status"], "authentication failed")
        self.assertEqual(self.source.snapshot()["sessions"], [])
        self.assertEqual(self.source.snapshot()["alexa_activity"], [])

    async def packet(self, sessions=(), activity=None, **extra):
        data = {"schema_version": 1, "server_time": 1000, "sessions": list(sessions), **extra}
        if activity is not None:
            data["alexa_activity"] = activity
        self.get.return_value = json.dumps(data).encode(), "application/json"
        await self.source.poll()
        return self.source.snapshot()

    def activity(self, activity_id="alexa-room", count=7):
        return {"activity_id": activity_id, "user_id": 1, "source": "alexa",
                "selection_kind": "station", "selection_label": "Fixture station",
                "control_count": count, "last_control": "play", "last_control_at": 999,
                "last_event": "PlaybackStarted", "last_event_at": 1000}

    async def test_buffered_speakers_and_native_sessions_keep_independent_identities_and_metrics(self):
        native = session(1, "music", "playing")
        native.update(client_type="ios", bitrate_kbps=320, bandwidth_bps=1500000,
                      encoding="AAC", bitrate_source="source_metadata")
        room1 = dict(session(1, "music", "playing"), session_id="room-one", source="alexa",
                     client_type="alexa", device="Kitchen", output="Sonos", bandwidth_bps=0,
                     active_http_streams=0)
        room2 = dict(room1, session_id="room-two", device="Office", state="paused", playing=False)
        snapshot = await self.packet([native, room1, room2], [self.activity()])
        rows = {r["session_id"]:r for r in snapshot["sessions"]}
        self.assertEqual(set(rows), {"1", "room-one", "room-two"})
        self.assertTrue(rows["room-one"]["playing"])
        self.assertEqual(rows["room-one"]["state"], "playing")
        self.assertEqual(rows["room-one"]["source"], "alexa")
        self.assertEqual(rows["room-one"]["bandwidth_bps"], 0)
        self.assertEqual(rows["1"]["bitrate_kbps"], 320)
        self.assertEqual(rows["1"]["bandwidth_bps"], 1500000)
        self.assertEqual(rows["1"]["encoding"], "AAC")
        self.assertFalse(rows["room-two"]["playing"])

    async def test_success_replaces_removed_sessions_and_commands_without_ghosts(self):
        a = session(1, "music", "playing")
        b = dict(a, session_id="parallel", source="alexa")
        await self.packet([a, b], [self.activity()])
        snapshot = await self.packet([a], [])
        self.assertEqual([r["session_id"] for r in snapshot["sessions"]], ["1"])
        self.assertEqual(snapshot["alexa_activity"], [])
        snapshot = await self.packet([], [])
        self.assertEqual(snapshot["sessions"], [])

    async def test_command_retries_duplicate_ids_and_counter_resets_are_absolute(self):
        a = self.activity()
        for _ in range(2):
            snapshot = await self.packet([], [a, a])
            self.assertEqual(len(snapshot["alexa_activity"]), 1)
            self.assertEqual(snapshot["alexa_activity"][0]["control_count"], 7)
        snapshot = await self.packet([], [dict(a, control_count=0), self.activity("other-room", 2)])
        self.assertEqual([r["control_count"] for r in snapshot["alexa_activity"]], [0, 2])
        self.assertEqual(snapshot["sessions"], [])

    async def test_poll_after_and_retry_after_are_respected(self):
        await self.packet([], [], poll_after_seconds=17)
        self.assertEqual(self.source.delay, 17)
        self.assertEqual(await self.source.poll(), 17)
        self.get.side_effect = UpstreamError(429, 90)
        self.assertEqual(await self.source.poll(), 90)
        self.get.side_effect = None
        await self.packet([], [], poll_after_seconds=8)
        self.assertEqual(self.source.delay, 8)
        self.assertEqual(await self.source.poll(), 8)

    async def test_failures_do_not_extend_playback_or_command_expiry(self):
        await self.packet([session(1, "music", "playing")], [self.activity()])
        self.clock.return_value = 110
        self.get.side_effect = TimeoutError()
        await self.source.poll()
        snapshot = self.source.snapshot()
        self.assertEqual(snapshot["status"], "unavailable")
        self.assertEqual(snapshot["sessions"][0]["fresh_seconds"], 10)
        self.assertEqual(snapshot["alexa_activity"][0]["fresh_seconds"], 10)
        self.clock.return_value = 121
        self.assertEqual(self.source.snapshot()["sessions"], [])
        self.assertEqual(self.source.snapshot()["alexa_activity"], [])

    async def test_older_feed_and_malformed_response_do_not_mix_snapshots(self):
        a = self.activity()
        await self.packet([session(1, "music", "playing")], [a])
        self.get.return_value = json.dumps({"schema_version": 1, "server_time": 1000,
                                           "sessions": [], "alexa_activity": [dict(a, control_count=-1)]}).encode(), "application/json"
        await self.source.poll()
        self.assertEqual(self.source.snapshot()["status"], "unavailable")
        self.assertEqual(len(self.source.snapshot()["sessions"]), 1)
        self.assertEqual(len(self.source.snapshot()["alexa_activity"]), 1)
        snapshot = await self.packet([session(1, "music", "playing")])
        self.assertFalse(snapshot["alexa_activity_supported"])
        self.assertEqual(snapshot["alexa_activity"], [])
        self.assertEqual(self.source.delay, 5)

    async def test_expired_command_history_and_missing_counts(self):
        old = dict(self.activity(), last_control_at=1000-86401)
        missing = self.activity("unknown-count")
        missing.pop("control_count")
        snapshot = await self.packet([], [old, missing])
        self.assertEqual(len(snapshot["alexa_activity"]), 1)
        self.assertIsNone(snapshot["alexa_activity"][0]["control_count"])

    async def test_revocation_clears_both_views_and_protected_artwork(self):
        item = session(1, "music", "playing", "/art/1")
        snapshot = await self.packet([item], [self.activity()])
        key = snapshot["sessions"][0]["cover_id"]
        self.get.return_value = b"fixture-art", "image/png"
        self.assertEqual((await self.source.artwork(key)).status_code, 200)
        self.get.side_effect = UpstreamError(403)
        await self.source.poll()
        self.assertEqual(self.source.snapshot()["sessions"], [])
        self.assertEqual(self.source.snapshot()["alexa_activity"], [])
        self.assertEqual(len(self.source.cache), 0)
        self.assertEqual((await self.source.artwork(key)).status_code, 404)

    async def test_revocation_during_artwork_fetch_cannot_return_old_art(self):
        item = session(1, "music", "playing", "/art/1")
        key = (await self.packet([item], [self.activity()]))["sessions"][0]["cover_id"]
        entered, release = threading.Event(), threading.Event()
        def get(url, *args):
            if url.endswith("now-playing"):
                raise UpstreamError(401)
            entered.set()
            release.wait(2)
            return b"fixture-art", "image/png"
        self.get.side_effect = get
        request = asyncio.create_task(self.source.artwork(key))
        self.assertTrue(await asyncio.to_thread(entered.wait, 1))
        await self.source.poll()
        release.set()
        self.assertEqual((await request).status_code, 404)
        self.assertEqual(len(self.source.cache), 0)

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

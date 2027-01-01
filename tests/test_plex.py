from __future__ import annotations

import unittest

from edgewatch.plex import parse_sessions, summarize_plex


class PlexTests(unittest.TestCase):
    def test_transcode_session_parsing(self) -> None:
        payload = {
            "MediaContainer": {
                "Metadata": [{
                    "ratingKey": "42",
                    "type": "episode",
                    "title": "The Test",
                    "parentTitle": "Season 1",
                    "grandparentTitle": "Edge Show",
                    "duration": 3600000,
                    "viewOffset": 1800000,
                    "User": {"id": "user-42", "title": "Alex"},
                    "Player": {
                        "title": "Living Room Roku",
                        "location": "wan",
                        "state": "playing",
                        "secure": True,
                        "machineIdentifier": "client-abc",
                        "playbackId": "playback-123",
                        "playbackSessionId": "playback-session-456",
                        "userID": "user-42",
                    },
                    "Session": {"id": "abc", "bandwidth": 8000},
                    "TranscodeSession": {
                        "videoDecision": "transcode",
                        "audioDecision": "copy",
                        "videoResolution": "1080",
                        "videoCodec": "h264",
                        "audioCodec": "aac",
                    },
                    "Media": [{"videoResolution": "4k", "videoCodec": "hevc", "audioCodec": "eac3"}],
                }]
            }
        }
        sessions = parse_sessions(payload, "Media Node A", now_epoch=100)
        self.assertEqual(len(sessions), 1)
        session = sessions[0]
        self.assertEqual(session["user"], "Alex")
        self.assertEqual(session["user_id"], "user-42")
        self.assertEqual(session["client_identifier"], "client-abc")
        self.assertEqual(session["playback_id"], "playback-123")
        self.assertEqual(session["playback_session_id"], "playback-session-456")
        self.assertEqual(session["mode"], "Transcode")
        self.assertEqual(session["progress_percent"], 50.0)
        self.assertEqual(session["bandwidth_kbps"], 8000)
        summary = summarize_plex([{"ok": True, "sessions": sessions}])
        self.assertEqual(summary["active_streams"], 1)
        self.assertEqual(summary["transcode"], 1)

    def test_direct_play_without_transcode(self) -> None:
        payload = {"MediaContainer": {"Metadata": [{
            "title": "Movie",
            "Media": [{"videoDecision": "directplay", "audioDecision": "directplay"}],
        }]}}
        self.assertEqual(parse_sessions(payload, "Media Node B")[0]["mode"], "Direct Play")

    def test_corrupt_live_tv_estimate_stays_unknown_without_a_guessed_conversion(self) -> None:
        payload = {"MediaContainer": {"Metadata": [{
            "grandparentTitle": "Example live TV", "Session": {"bandwidth": 21000000},
            "Media": [{"Part": [{"Stream": [{"streamType": 1, "bitrate": 2147483647}]}]}],
        }]}}
        session = parse_sessions(payload, "Media Node A")[0]
        self.assertIsNone(session['bandwidth_kbps'])
        self.assertEqual(session['reported_bandwidth_kbps'], 21000000)
        self.assertEqual(session['bandwidth_status'], 'invalid')

    def test_bandwidth_candidates_keep_zero_and_valid_high_rates_and_fallback(self) -> None:
        for raw in (0, 8000, '21000', 1000000):
            with self.subTest(raw=raw):
                payload = {'Metadata': [{'Session': {'bandwidth': raw}, 'TranscodeSession': {'bandwidth': 4000}}]}
                row = parse_sessions(payload, 'Test')[0]
                self.assertEqual(row['bandwidth_kbps'], int(raw))
                self.assertEqual(row['bandwidth_source'], 'plex_session')
        for session in ({}, {'bandwidth': 'invalid'}, {'bandwidth': 21000000}):
            row = parse_sessions({'Metadata': [{'Session': session, 'TranscodeSession': {'bandwidth': 8000}}]}, 'Test')[0]
            self.assertEqual(row['bandwidth_kbps'], 8000)
            self.assertEqual(row['bandwidth_source'], 'plex_transcode')

    def test_missing_and_invalid_bandwidth_never_turn_into_zero(self) -> None:
        for value in (None, '', -1, 'invalid', True, 1.5, float('inf'), float('nan'), 10000000):
            with self.subTest(value=value):
                row = parse_sessions({'Metadata': [{'Session': {'bandwidth': value}}]}, 'Test')[0]
                self.assertIsNone(row['bandwidth_kbps'])
                self.assertEqual(row['bandwidth_status'], 'missing' if value in (None, '') else 'invalid')

    def test_partial_aggregate_is_unknown_with_an_explicit_known_subtotal(self) -> None:
        sessions = parse_sessions({'Metadata': [{'Session': {'bandwidth': n}} for n in (8000, 21000000, 0)]}, 'Test')
        summary = summarize_plex([{'ok': True, 'sessions': sessions}])
        self.assertEqual(summary['active_streams'], 3)
        self.assertEqual(summary['known_bandwidth_kbps'], 8000)
        self.assertEqual(summary['unknown_bandwidth_sessions'], 1)
        self.assertIsNone(summary['bandwidth_kbps'])
        for values, expected in (([], 0), ([{'bandwidth_kbps': 0}], 0), ([{'bandwidth_kbps': 8000}], 8000)):
            summary = summarize_plex([{'sessions': values}])
            self.assertEqual(summary['bandwidth_kbps'], expected)
            self.assertEqual(summary['unknown_bandwidth_sessions'], 0)

    def test_live_channel_uses_selected_media_and_preserves_program_title(self) -> None:
        item = {'grandparentTitle': 'Space Series', 'title': 'Episode One', 'live': '1',
                'Media': [{'channelCallSign': 'Other channel'},
                          {'selected': True, 'channelCallSign': '161 - BBS - Space',
                           'channelIdentifier': 'C251.example', 'channelNumber': '161'}]}
        row = parse_sessions({'Metadata': [item]}, 'Test')[0]
        self.assertEqual(row['title'], 'Space Series')
        self.assertEqual(row['channel_name'], '161 - BBS - Space')
        self.assertEqual(row['channel_number'], '161')
        self.assertEqual(row['channel_identifier'], 'C251.example')
        self.assertIs(row['live'], True)

    def test_top_level_channel_fields_and_missing_metadata_are_explicit(self) -> None:
        for item, expected in [({'live': 1}, ('', True)), ({'title': 'Movie'}, ('', False)),
                               ({'channelTitle': 'ABC', 'live': True}, ('ABC', True)),
                               ({'Media': {'channelCallSign': ' ABC\n Local ', 'protocol': 'hls',
                                           'channelIdentifier': 'abc.example'}}, ('ABC Local', True))]:
            with self.subTest(item=item):
                row = parse_sessions({'Metadata': [item]}, 'Test')[0]
                self.assertEqual((row['channel_name'], row['live']), expected)


if __name__ == "__main__":
    unittest.main()

"""Recorded alert lookup and offline fallback, without any provider calls."""
from __future__ import annotations

import array
import hashlib
import tempfile
import unittest
import wave
from pathlib import Path
from unittest.mock import patch

from edgewatch.voice_sip import (
    TEST_MESSAGE,
    recorded_speech,
    recorded_voice_available,
    speech_file,
    voice_preview_path,
)


def write_audio(path):
    with wave.open(str(path), 'wb') as target:
        target.setparams((1, 2, 24000, 0, 'NONE', 'not compressed'))
        target.writeframes(array.array('h', [1200, -1200] * 2400).tobytes())


class RecordedVoiceTests(unittest.TestCase):
    def test_composes_recorded_sentences_with_local_fallback_for_a_new_service(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            prompts, call = root / 'prompts', root / 'call'
            prompts.mkdir()
            call.mkdir()
            sentence = 'EdgeWatch critical alert.'
            write_audio(prompts / (hashlib.sha256(sentence.encode()).hexdigest() + '.wav'))
            with (patch('edgewatch.voice_sip.RECORDED_DIR', prompts),
                  patch('edgewatch.voice_sip.neural_voice_available', return_value=False),
                  patch('edgewatch.voice_sip.subprocess.run', side_effect=lambda *a, **k: write_audio(call / 'spoken.wav')) as synthesize):
                speech_file(call, sentence + ' New service is unavailable.')
                synthesize.assert_called_once()
                self.assertEqual(synthesize.call_args.kwargs['input'], b'New service is unavailable.')
            with wave.open(str(call / 'prompt.wav'), 'rb') as audio:
                self.assertEqual(audio.getframerate(), 8000)
                self.assertGreater(audio.getnframes(), 400000)

    def test_exact_message_recording_is_used_offline_and_resampled_for_sip(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            prompts, call = root / 'prompts', root / 'call'
            prompts.mkdir()
            call.mkdir()
            path = prompts / (hashlib.sha256(TEST_MESSAGE.encode()).hexdigest() + '.wav')
            write_audio(path)
            with (patch('edgewatch.voice_sip.RECORDED_DIR', prompts),
                  patch('edgewatch.voice_sip.subprocess.run') as synthesize):
                self.assertTrue(recorded_voice_available())
                self.assertEqual(voice_preview_path(), path)
                self.assertEqual(recorded_speech(TEST_MESSAGE), path)
                self.assertIsNone(recorded_speech(TEST_MESSAGE + ' A different incident.'))
                self.assertIsNone(recorded_speech('../../arbitrary-file'))
                speech_file(call, TEST_MESSAGE)
                synthesize.assert_not_called()
            with wave.open(str(call / 'prompt.wav'), 'rb') as audio:
                self.assertEqual((audio.getnchannels(), audio.getsampwidth(), audio.getframerate()), (1, 2, 8000))
                self.assertTrue(any(audio.readframes(1600)))
            self.assertTrue(path.exists())
            self.assertFalse((call / 'spoken.wav').exists())

    def test_missing_or_corrupt_recording_falls_back_to_local_speech(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            prompts, call = root / 'prompts', root / 'call'
            prompts.mkdir()
            call.mkdir()
            path = prompts / (hashlib.sha256(TEST_MESSAGE.encode()).hexdigest() + '.wav')
            for corrupt in (False, True):
                with self.subTest(corrupt=corrupt):
                    if corrupt:
                        path.write_bytes(b'not a WAV')
                    with (patch('edgewatch.voice_sip.RECORDED_DIR', prompts),
                          patch('edgewatch.voice_sip.neural_voice_available', return_value=False),
                          patch('edgewatch.voice_sip.subprocess.run', side_effect=lambda *a, **k: write_audio(call / 'spoken.wav')) as synthesize):
                        self.assertFalse(recorded_voice_available())
                        write_audio(call / 'spoken.wav')  # Interrupted synthesis from a previous message.
                        speech_file(call, TEST_MESSAGE)
                        synthesize.assert_called_once()
                    self.assertTrue((call / 'prompt.wav').exists())


if __name__ == '__main__':
    unittest.main()

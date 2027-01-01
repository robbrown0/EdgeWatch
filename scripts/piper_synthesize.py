"""Standalone optional speech runtime; receives alert text only on stdin."""
import json
import sys
import wave
from pathlib import Path

import onnxruntime
from piper_tts import PiperVoice
from piper_tts.config import PiperConfig


def main():
    model, output = map(Path, sys.argv[1:3])
    options = onnxruntime.SessionOptions()
    options.intra_op_num_threads = 1
    options.inter_op_num_threads = 1
    voice = PiperVoice(
        config=PiperConfig.from_dict(json.loads(Path(str(model) + '.json').read_text())),
        session=onnxruntime.InferenceSession(str(model), sess_options=options, providers=['CPUExecutionProvider']),
    )
    with wave.open(str(output), 'wb') as target:
        voice.synthesize_wav(sys.stdin.read(4096), target)


if __name__ == '__main__':
    main()

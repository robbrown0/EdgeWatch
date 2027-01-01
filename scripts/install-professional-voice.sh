#!/usr/bin/env bash
set -euo pipefail
if [[ "$(id -u)" == 0 ]]; then
  echo "Run this installer as your normal checkout user with sudo available." >&2
  exit 1
fi
voice_script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
voice_build_dir=$(mktemp -d "${PWD}/.edgewatch-voice-build.XXXXXX")
trap 'rm -rf -- "$voice_build_dir"' EXIT
python3 -m venv "$voice_build_dir/runtime"
"$voice_build_dir/runtime/bin/python" -m pip install 'piper-tts==1.9.0'
cp "$voice_script_dir/piper_synthesize.py" "$voice_build_dir/runtime/synthesize.py"
"$voice_build_dir/runtime/bin/python" - "$voice_build_dir/models" <<'PY'
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

root = Path(sys.argv[1])
root.mkdir()
revision = 'b35e8d70c72a6e090b48d2886a80bce91d8a9593'
base = 'https://huggingface.co/rhasspy/piper-voices/resolve/' + revision + '/en/en_US/ljspeech/medium/'
provenance = {'repository': 'rhasspy/piper-voices', 'revision': revision, 'model': 'en_US-ljspeech-medium', 'files': {}}
for name in ['en_US-ljspeech-medium.onnx', 'en_US-ljspeech-medium.onnx.json', 'MODEL_CARD']:
    target = root / name
    with urllib.request.urlopen(base + name, timeout=60) as source, target.open('wb') as output:
        while chunk := source.read(1024 * 1024):
            output.write(chunk)
    provenance['files'][name] = hashlib.sha256(target.read_bytes()).hexdigest()
(root / 'provenance.json').write_text(json.dumps(provenance, indent=2) + '\n')
PY
"$voice_build_dir/runtime/bin/python" "$voice_build_dir/runtime/synthesize.py" \
  "$voice_build_dir/models/en_US-ljspeech-medium.onnx" "$voice_build_dir/models/preview.wav" <<'TEXT'
Hello. This is a test of the EdgeWatch monitoring system. Press one to confirm you received this call, or press nine to test the snooze control.
TEXT
voice_stamp=$(date -u +%Y%m%dT%H%M%SZ)
sudo install -d -o root -g edgewatch -m 0750 /opt/edgewatch
for voice_part in runtime models; do
  voice_target="/opt/edgewatch/voice-${voice_part}"
  sudo cp -a "$voice_build_dir/$voice_part" "${voice_target}.new-${voice_stamp}"
  sudo chown -R root:edgewatch "${voice_target}.new-${voice_stamp}"
  sudo chmod -R g+rX,o-rwx "${voice_target}.new-${voice_stamp}"
  if sudo test -e "$voice_target"; then
    sudo mv "$voice_target" "${voice_target}.backup-${voice_stamp}"
  fi
  sudo mv "${voice_target}.new-${voice_stamp}" "$voice_target"
done
echo "Professional local voice installed. Preview it in EdgeWatch Administration."

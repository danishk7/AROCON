"""Verify packaged evidence, run regression tests and replay archived assessments."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
DATA = ROOT / 'data'


def verify_manifest(directory):
    expected = json.loads((directory / 'SHA256_MANIFEST.json').read_text())
    for name, digest in expected.items():
        target = (directory / name).resolve()
        if not target.is_relative_to(directory.resolve()):
            raise ValueError(f'Invalid manifest path: {name}')
        if hashlib.sha256(target.read_bytes()).hexdigest() != digest:
            raise ValueError(f'Checksum mismatch: {name}')
    print(f'Integrity: {len(expected)} files verified in {directory.name}', flush=True)


def main():
    verify_manifest(ROOT)
    verify_manifest(DATA)
    env = {**os.environ, 'P06_ARCHIVES': str(DATA), 'PYTHONDONTWRITEBYTECODE': '1'}
    with tempfile.TemporaryDirectory(prefix='arocon-') as temp:
        output = Path(temp) / 'replay_summary.json'
        subprocess.run([sys.executable, '-m', 'unittest', 'discover', '-s', 'src', '-v'],
                       cwd=ROOT, env=env, check=True)
        subprocess.run([sys.executable, 'src/replay_policy_version.py', str(DATA), str(output)],
                       cwd=ROOT, env=env, check=True)
        actual = json.loads(output.read_text())
        reference = json.loads((DATA / 'REPLAY_VERIFICATION.json').read_text())
        if actual != reference:
            raise ValueError('Replay summary differs from archived reference')
        verify_manifest(DATA)
    print('PASS: regression suite and archived assessment replay; no model calls.', flush=True)


if __name__ == '__main__':
    main()

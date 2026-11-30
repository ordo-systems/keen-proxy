"""Verify the release catalog preflight without writing data or contacting GitHub."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

CHECKER = Path(__file__).resolve().parents[2] / 'tools/update-presets.py'
PUBLISHED = {
    'internal/catalog/presets.version': b'v0.5.0\n',
    'internal/catalog/presets.json': b'[{"id":"fixture"}]\n',
    'PRESET_SOURCES.md': b'# Fixture sources\n',
}


class PresetFreshnessTest(unittest.TestCase):
    def check(self, local_changes=None, **metadata):
        release = dict(tagName='v0.5.0', isDraft=False, isPrerelease=False, assets=[
            dict(name=Path(path).name, digest='sha256:' + hashlib.sha256(data).hexdigest())
            for path, data in PUBLISHED.items() if not path.endswith('.version')
        ])
        release.update(metadata)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            local = PUBLISHED | (local_changes or {})
            for name, data in local.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            gh = root / 'gh'
            gh.write_text('''#!/bin/sh
[ "$1 $2" = 'release view' ] || exit 92
printf '%s\\n' "$FIXTURE_RELEASE"
''')
            gh.chmod(0o700)
            env = dict(os.environ, PATH=f'{root}{os.pathsep}{os.environ["PATH"]}',
                       FIXTURE_RELEASE=json.dumps(release))
            result = subprocess.run([sys.executable, str(CHECKER), '--check'], cwd=root,
                                    env=env, capture_output=True, text=True, timeout=8)
            self.assertEqual({str(p.relative_to(root)): p.read_bytes()
                              for p in root.rglob('*') if p.is_file() and p != gh}, local)
            return result

    def test_matching_stable_release_passes(self):
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('v0.5.0', result.stdout)

    def test_stale_pin_names_both_versions(self):
        result = self.check({'internal/catalog/presets.version': b'v0.3.0\n'})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('v0.3.0 differs from latest stable v0.5.0', result.stderr)

    def test_rejects_changed_catalog_or_source_notice(self):
        for name in ('internal/catalog/presets.json', 'PRESET_SOURCES.md'):
            with self.subTest(name=name):
                result = self.check({name: b'wrong\n'})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f'{Path(name).name} bytes do not match', result.stderr)

    def test_fails_closed_without_stable_asset_metadata(self):
        for metadata in ({'isPrerelease': True}, {'assets': []}):
            with self.subTest(metadata=metadata):
                self.assertNotEqual(self.check(**metadata).returncode, 0)

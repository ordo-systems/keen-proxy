"""Verify the release catalog preflight without writing data or contacting GitHub."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

CHECKER = Path(__file__).resolve().parents[2] / 'tools/update-presets.py'
PIN = 'internal/domain/catalog/presets.version'
LICENSE = 'LICENSES/presets/fixture.txt'
ARCHIVE = 'keenproxy-preset-notices.tar.gz'
PUBLISHED = {
    PIN: b'v0.10.0\n',
    'internal/domain/catalog/presets.json': b'[{"id":"fixture"}]\n',
    'PRESET_SOURCES.md': b'# Fixture sources\n',
    LICENSE: b'Fixture license\n',
}


class PresetFreshnessTest(unittest.TestCase):
    def check(self, local_changes=None, unverified_asset=None):
        catalog = PUBLISHED['internal/domain/catalog/presets.json']
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode='w:gz') as tar:
            license_info = tarfile.TarInfo('LICENSES/fixture.txt')
            license_info.size = len(PUBLISHED[LICENSE])
            tar.addfile(license_info, io.BytesIO(PUBLISHED[LICENSE]))
        assets = {
            'presets.json': catalog,
            'PRESET_SOURCES.md': PUBLISHED['PRESET_SOURCES.md'],
            'sources.lock.json': json.dumps({
                'output_sha256': hashlib.sha256(catalog).hexdigest(),
                'sources': {'fixture': {'license_file': 'LICENSES/fixture.txt'}},
            }).encode(),
            ARCHIVE: archive.getvalue(),
        }
        assets['SHA256SUMS'] = ''.join(
            f'{hashlib.sha256(data).hexdigest()}  {name}\n' for name, data in assets.items()
        ).encode()

        def release(tag, **fields):
            return dict(tag_name=tag, draft=False, prerelease=False, assets=[]) | fields

        published = release('v0.10.0', assets=[
            dict(name=name, digest=None if name == unverified_asset else 'sha256:' + hashlib.sha256(data).hexdigest())
            for name, data in assets.items()
        ])
        pages = [[release('v0.9.0'), release('v2.0.0', draft=True),
                  release('v3.0.0', prerelease=True), release('v4.0.0-rc.1'),
                  release('v5.0.0+metadata'), release('v06.0.0')], [published]]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / 'checkout'
            files = Path(temp) / 'assets'
            files.mkdir()
            for name, data in assets.items():
                (files / name).write_bytes(data)
            for name, data in (PUBLISHED | (local_changes or {})).items():
                if data is not None:
                    path = root / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(data)
            gh = Path(temp) / 'gh'
            gh.write_text('''#!/bin/sh
set -eu
if [ "$*" = 'api repos/ordo-systems/keenproxy-presets/releases?per_page=100 --paginate --slurp' ]; then
    printf '%s\\n' "$FIXTURE_RELEASES"
    exit 0
fi
[ "$1 $2 $3 $4 $5 $6" = 'release download v0.10.0 --repo ordo-systems/keenproxy-presets --dir' ] || exit 92
dir=$7
shift 7
while [ "$#" -ne 0 ]; do
    [ "$1" = --pattern ] || exit 93
    cp "$FIXTURE_ASSETS/$2" "$dir/$2"
    shift 2
done
''')
            gh.chmod(0o700)
            env = dict(os.environ, PATH=f'{temp}{os.pathsep}{os.environ["PATH"]}',
                       FIXTURE_RELEASES=json.dumps(pages), FIXTURE_ASSETS=str(files),
                       GITHUB_OUTPUT=str(root / 'github-output'))

            def snapshot():
                return {path.relative_to(root): (path.stat().st_mtime_ns,
                        path.read_bytes() if path.is_file() else None)
                        for path in (root, *root.rglob('*'))}

            before = snapshot()
            result = subprocess.run([sys.executable, str(CHECKER), '--check'], cwd=root,
                                    env=env, capture_output=True, text=True, timeout=8)
            self.assertEqual(snapshot(), before)
            return result

    def test_matching_highest_stable_release_on_second_page(self):
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('matches stable v0.10.0', result.stdout)

    def test_stale_pin_names_both_versions(self):
        result = self.check({PIN: b'v0.9.0\n'})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('v0.9.0 is older than latest stable v0.10.0', result.stderr)

    def test_newer_pin_is_not_a_published_stable_release(self):
        result = self.check({PIN: b'v2.0.0\n'})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('v2.0.0 is newer than latest stable v0.10.0', result.stderr)

    def test_rejects_changed_vendored_files(self):
        for name in ('internal/domain/catalog/presets.json', 'PRESET_SOURCES.md', LICENSE):
            with self.subTest(name=name):
                result = self.check({name: b'wrong\n'})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f'{name} bytes do not match', result.stderr)

    def test_rejects_missing_or_extra_license(self):
        for name, contents in ((LICENSE, None), ('LICENSES/presets/extra.txt', b'extra')):
            with self.subTest(name=name):
                result = self.check({name: contents})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('license inventory does not match', result.stderr)
                self.assertIn(name, result.stderr)

    def test_fails_closed_without_published_archive_digest(self):
        result = self.check(unverified_asset=ARCHIVE)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f'published digest mismatch: {ARCHIVE}', result.stderr)

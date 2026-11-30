"""Exercise the SBOM normalization and vulnerability-scan guards without network access."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
GENERATE_SBOM = ROOT / 'tools/generate-sbom.sh'
VULNCHECK = ROOT / 'tools/vulncheck.sh'

# Stands in for Syft: lists the staged binaries and, like the real tool, emits a
# per-run timestamp and random namespace that the generator must normalize.
FAKE_SYFT = r'''#!/usr/bin/env bash
set -euo pipefail
for arg in "$@"; do
    case "$arg" in
        dir:*) stage=${arg#dir:} ;;
        spdx-json=*) output=${arg#spdx-json=} ;;
    esac
done
packages=$(cd "$stage/bin" && ls | jq -R '{name: .}' | jq -s .)
jq -n --argjson packages "$packages" --arg ns "random-$RANDOM$RANDOM" --arg now "$(date +%s%N)" \
    '{spdxVersion: "SPDX-2.3", documentNamespace: $ns, creationInfo: {created: $now}, packages: $packages}' \
    > "$output"
'''


@unittest.skipUnless(shutil.which('jq') and shutil.which('git'), 'SBOM generation requires jq and git')
class GenerateSbomTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root / 'source'
        (self.source / 'web').mkdir(parents=True)
        (self.source / 'web/package.json').write_text('{}\n')
        (self.source / 'web/package-lock.json').write_text('{}\n')
        git = ['git', '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid']
        subprocess.run(['git', 'init', '-q'], cwd=self.source, check=True)
        subprocess.run([*git, 'add', '.'], cwd=self.source, check=True)
        subprocess.run([*git, 'commit', '-q', '-m', 'fixture'], cwd=self.source, check=True,
                       env=dict(os.environ, GIT_COMMITTER_DATE='2026-01-02T03:04:05+02:00'))
        self.dist = self.root / 'dist'
        self.dist.mkdir()
        for name in ('keenproxy-linux-amd64', 'keenproxy-lite-linux-amd64', 'keenproxy-linux-test'):
            (self.dist / name).write_text(name + '\n')
        self.syft = self.root / 'syft'
        self.syft.write_text(FAKE_SYFT)
        self.syft.chmod(0o755)

    def generate(self, name):
        output = self.root / name
        result = subprocess.run(['bash', str(GENERATE_SBOM), str(self.dist), str(output), 'v1.2.3'],
                                cwd=self.source, env=dict(os.environ, SYFT=str(self.syft)),
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        return output

    def test_identical_payloads_match_and_changed_inventories_differ(self):
        first = self.generate('first.json')
        second = self.generate('second.json')
        self.assertEqual(first.read_bytes(), second.read_bytes())

        document = json.loads(first.read_text())
        commit = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=self.source, check=True,
                                capture_output=True, text=True).stdout.strip()
        self.assertEqual(document['creationInfo']['created'], '2026-01-02T01:04:05Z')
        self.assertRegex(document['documentNamespace'],
                         rf'^https://spdx\.org/spdxdocs/keenproxy-v1\.2\.3-{commit}-[0-9a-f]{{64}}$')
        self.assertEqual({package['name'] for package in document['packages']},
                         {'keenproxy-linux-amd64', 'keenproxy-lite-linux-amd64'})

        (self.dist / 'keenproxy-lite-linux-amd64').unlink()
        changed = json.loads(self.generate('changed.json').read_text())
        self.assertNotEqual(changed['documentNamespace'], document['documentNamespace'])

    def test_missing_binaries_fail(self):
        for path in self.dist.iterdir():
            path.unlink()
        result = subprocess.run(['bash', str(GENERATE_SBOM), str(self.dist), str(self.root / 'out.json'), 'v1.2.3'],
                                cwd=self.source, env=dict(os.environ, SYFT=str(self.syft)),
                                capture_output=True, text=True, timeout=30)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('no router binaries', result.stderr)
        self.assertFalse((self.root / 'out.json').exists())


@unittest.skipUnless(shutil.which('make'), 'tag discovery requires make')
class VulncheckTagsTest(unittest.TestCase):
    def test_missing_lite_tags_stop_before_scanning(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)
            (source / 'go.mod').write_text('module example.invalid/fixture\n\ngo 1.27.4\n')
            (source / 'Makefile').write_text('TAGS := with_fixture\n')
            result = subprocess.run(['bash', str(VULNCHECK), str(source)],
                                    capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn('cannot read build tags', result.stderr)
            self.assertNotIn('govulncheck', result.stdout)

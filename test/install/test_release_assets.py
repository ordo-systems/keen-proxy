"""Exercise release packaging and the publish transaction without GitHub writes."""
import hashlib
import json
import os
import shutil
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github/workflows/release.yml'
PUBLISH = ROOT / 'tools/publish-release-assets.sh'
PACKAGE_ASSETS = ROOT / 'packaging-ci/package-assets.py'
PACKAGE_TABLE = '# Fixture architecture map\n\namd64 x64-3.2 entware\namd64 x86_64 openwrt\n'
PACKAGE_KEYS = {'keenproxy.pub', 'keenproxy.pem'}
PACKAGE_FEED = {
    'Packages.gz', 'Packages.sig', 'Packages.rsa',
    'keenproxy_1.2.3-1_x64-3.2.ipk', 'keenproxy-lite_1.2.3-1_x64-3.2.ipk',
    'keenproxy_1.2.3-1_x86_64.ipk', 'keenproxy-lite_1.2.3-1_x86_64.ipk',
    'packages-x86_64.adb', 'keenproxy-1.2.3-r1-x86_64.apk', 'keenproxy-lite-1.2.3-r1-x86_64.apk',
}


def release_step(name):
    """Run the workflow's shell payload, not a separate packaging implementation."""
    lines = WORKFLOW.read_text().splitlines()
    start = lines.index('        run: |', lines.index('      - name: ' + name)) + 1
    end = start
    while end < len(lines) and (lines[end].startswith('          ') or not lines[end]):
        end += 1
    return textwrap.dedent('\n'.join(lines[start:end]))


@unittest.skipUnless(shutil.which('jq'), 'release identity pinning requires jq')
class ReleaseIdentityTest(unittest.TestCase):
    def test_explicit_request_rejects_release_renamed_after_lookup(self):
        boundary = r'''
gh() {
    case "$2" in
        repos/example/fixture/releases/42) echo '{"tag_name":"v1.2.4","draft":false}' ;;
        repos/example/fixture/commits/refs/tags/v1.2.4) printf '%040d\n' 1 ;;
        *) return 2 ;;
    esac
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / 'outputs'
            result = subprocess.run(['bash', '-ec', boundary + release_step('Pin release identity')],
                                    env=dict(os.environ, GITHUB_REPOSITORY='example/fixture',
                                             REQUESTED_TAG='v1.2.3', RELEASE_ID='42', CREATED='',
                                             CREATED_SHA='', GITHUB_OUTPUT=str(output)),
                                    capture_output=True, text=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('no longer matches the requested tag', result.stderr)
            self.assertFalse(output.exists())


class ProvenanceSelectionTest(unittest.TestCase):
    def test_only_a_new_draft_built_from_the_run_commit_is_attested(self):
        tagged = 'a' * 40
        cases = (
            ('new draft', 'false', tagged, 'true', ''),
            ('draft resumed from later main', 'false', 'b' * 40, 'false', '::warning::'),
            ('published repair', 'true', tagged, 'false', ''),
        )
        step = release_step('Select build provenance attestation')
        for name, recovery, run_sha, expected, warning in cases:
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                output = Path(tmp) / 'outputs'
                result = subprocess.run(['bash', '-ec', step],
                                        env=dict(os.environ, RELEASE_RECOVERY=recovery, GITHUB_SHA=run_sha,
                                                 RELEASE_REVISION=tagged, RELEASE_TAG='v1.2.3',
                                                 GITHUB_OUTPUT=str(output)),
                                        capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(output.read_text().splitlines(), ['attest=' + expected])
                if warning:
                    self.assertIn(warning, result.stdout)
                else:
                    self.assertNotIn('::warning::', result.stdout)


class PackageStagingTest(unittest.TestCase):
    def test_exact_package_outputs_are_staged_and_bad_outputs_are_rejected(self):
        for invalid in ('extra', 'missing', 'symlink', 'too_large', 'duplicate_arch', ''):
            with self.subTest(invalid=invalid), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                feed = root / 'output/feed'
                keys = root / 'output/keys'
                dist = root / 'dist'
                for directory in (feed, keys, dist):
                    directory.mkdir(parents=True)
                for parent, names in ((feed, PACKAGE_FEED), (keys, PACKAGE_KEYS)):
                    for name in names:
                        (parent / name).write_text(name + '\n')
                table = root / 'architectures.txt'
                table.write_text(PACKAGE_TABLE)
                if invalid == 'extra':
                    (keys / 'private.pem').touch()
                if invalid == 'missing':
                    (feed / 'Packages.rsa').unlink()
                if invalid == 'symlink':
                    (keys / 'keenproxy.pub').unlink()
                    (keys / 'keenproxy.pub').symlink_to('keenproxy.pem')
                if invalid == 'too_large':
                    with (feed / 'keenproxy-1.2.3-r1-x86_64.apk').open('wb') as asset:
                        asset.truncate(2 * 1024**3)
                if invalid == 'duplicate_arch':
                    table.write_text(PACKAGE_TABLE + 'amd64 x86_64 openwrt25\n')
                result = subprocess.run([sys.executable, '-I', PACKAGE_ASSETS, 'v1.2.3',
                                         table, root / 'output', dist], capture_output=True,
                                        text=True, timeout=10)
                if invalid:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(list(dist.iterdir()), [])
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    names = PACKAGE_FEED | PACKAGE_KEYS
                    self.assertEqual({path.name for path in dist.iterdir()}, names)
                    self.assertEqual(set(result.stdout.splitlines()), names | {'package-install.sh'})
                    for name in names:
                        self.assertEqual((dist / name).read_text(), name + '\n')


class PackageSigningIsolationTest(unittest.TestCase):
    def test_signing_cannot_execute_the_builder_in_the_tagged_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            trusted = root / 'packaging'
            untrusted = root / 'release-source/packaging'
            trusted.mkdir()
            untrusted.mkdir(parents=True)
            (untrusted / 'build.sh').write_text('touch "$GITHUB_WORKSPACE/untrusted-ran"\n')
            (trusted / 'build.sh').write_text(r'''
set -euo pipefail
test "$1" = v1.2.3
test "$2" = "$GITHUB_WORKSPACE/dist"
test "$3" = "$RUNNER_TEMP/keenproxy-packages"
test -z "${USIGN_SECRET:-}${USIGN_PUBLIC:-}${APK_PRIVATE:-}"
test "$(cat "$KEENPROXY_USIGN_SECRET_KEY")" = fixture-usign-secret
test "$(cat "$KEENPROXY_USIGN_PUBLIC_KEY")" = fixture-usign-public
test "$(cat "$KEENPROXY_APK_PRIVATE_KEY")" = fixture-apk-private
printf '%s\n' "$KEENPROXY_APK_PRIVATE_KEY" > "$GITHUB_WORKSPACE/key-path"
''')
            step = release_step('Sign packages from the retained release binaries')
            # Even an accidental change to the tagged cwd must not select its builder.
            result = subprocess.run(['bash', '-euc', step], env=dict(
                os.environ, RELEASE_TAG='v1.2.3', GITHUB_WORKSPACE=tmp, RUNNER_TEMP=tmp,
                USIGN_SECRET='fixture-usign-secret', USIGN_PUBLIC='fixture-usign-public',
                APK_PRIVATE='fixture-apk-private'), cwd=untrusted.parent, capture_output=True,
                text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse((root / 'untrusted-ran').exists())
            self.assertFalse(Path((root / 'key-path').read_text().strip()).exists())

    def test_preflight_rejects_changed_or_symlinked_tagged_definitions(self):
        for invalid in ('changed', 'symlinked_file', 'symlinked_directory', ''):
            with self.subTest(invalid=invalid), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                tagged = root / 'release-source'
                for directory in ('packaging', 'tools'):
                    (root / directory).mkdir()
                    (tagged / directory).mkdir(parents=True)
                for name in ('packaging/build.sh', 'packaging/lifecycle.sh',
                             'packaging/architectures.txt', 'tools/package-install.sh'):
                    (root / name).write_text(name + '\n')
                    shutil.copyfile(root / name, tagged / name)
                builder = tagged / 'packaging/build.sh'
                if invalid == 'changed':
                    builder.write_text('a changed signer\n')
                if invalid == 'symlinked_file':
                    builder.unlink()
                    builder.symlink_to(root / 'packaging/build.sh')
                if invalid == 'symlinked_directory':
                    shutil.rmtree(builder.parent)
                    builder.parent.symlink_to(root / 'packaging', target_is_directory=True)
                dist = root / 'dist'
                dist.mkdir()
                body = (tagged / 'tools/package-install.sh').read_bytes()
                (dist / 'package-install.sh').write_bytes(body)
                (dist / 'SHA256SUMS').write_text(f'{hashlib.sha256(body).hexdigest()}  package-install.sh\n')
                step = release_step('Validate tagged package inputs')
                boundary = 'git() { printf "%s\\n" "$RELEASE_REVISION"; }\n'
                result = subprocess.run(['bash', '-euc', boundary + step], env=dict(
                    os.environ, RELEASE_TAG='v1.2.3', RELEASE_REVISION='a' * 40), cwd=root,
                    capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode == 0, not invalid, result.stderr)


class ReleaseBootstrapContractTest(unittest.TestCase):
    def test_first_tag_with_bootstrap_is_v0_10_2(self):
        boundary = r'''
git() {
    case "$1" in
        rev-parse) printf '%s\n' "$RELEASE_REVISION" ;;
        cat-file) return 0 ;;
        merge-base) return 1 ;;
        *) return 2 ;;
    esac
}
'''
        contract = release_step('Check version and select verification contract')
        for tag, expected in (('v0.10.1', 'false'), ('v0.10.2', 'true'), ('v0.11.0', 'true')):
            with self.subTest(tag=tag), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'tools').mkdir()
                for name in ('bootstrap.sh', 'S99keenproxy', 'keenproxy.openwrt'):
                    (root / 'tools' / name).touch()
                (root / 'version.txt').write_text(tag[1:] + '\n')
                output = root / 'outputs'
                result = subprocess.run(['bash', '-ec', boundary + contract], cwd=root,
                                        env=dict(os.environ, RELEASE_TAG=tag, RELEASE_REVISION='a' * 40,
                                                 RECOVERY='false', GITHUB_OUTPUT=str(output)),
                                        capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('bootstrap=' + expected, output.read_text().splitlines())

    def test_sbom_follows_the_tagged_generator(self):
        boundary = r'''
git() {
    case "$1" in
        rev-parse) printf '%s\n' "$RELEASE_REVISION" ;;
        cat-file) return 0 ;;
        merge-base) return 1 ;;
        *) return 2 ;;
    esac
}
'''
        contract = release_step('Check version and select verification contract')
        for generator, expected in ((False, 'false'), (True, 'true')):
            with self.subTest(generator=generator), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'tools').mkdir()
                names = ['bootstrap.sh', 'S99keenproxy', 'keenproxy.openwrt']
                if generator:
                    names.append('generate-sbom.sh')
                for name in names:
                    (root / 'tools' / name).touch()
                (root / 'version.txt').write_text('1.2.3\n')
                output = root / 'outputs'
                result = subprocess.run(['bash', '-ec', boundary + contract], cwd=root,
                                        env=dict(os.environ, RELEASE_TAG='v1.2.3', RELEASE_REVISION='a' * 40,
                                                 RECOVERY='true', GITHUB_OUTPUT=str(output)),
                                        capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('sbom=' + expected, output.read_text().splitlines())


@unittest.skipUnless(sys.platform == 'linux', 'release packaging requires GNU tar')
class ReleaseAssetsTest(unittest.TestCase):
    def test_release_package_preserves_platform_asset_boundary(self):
        for native, with_sources in ((False, False), (True, False), (True, True)):
            with self.subTest(native=native, with_sources=with_sources), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                tools = root / 'tools'
                dist = root / 'dist'
                tools.mkdir()
                dist.mkdir()
                (root / 'LICENSES').mkdir()
                for name in ('LICENSE', 'THIRD_PARTY_NOTICES.md'):
                    (root / name).write_text('fixture notice\n')
                if with_sources:
                    (root / 'PRESET_SOURCES.md').write_text('preset sources\n')
                    pin = root / 'internal/catalog/presets.version'
                    pin.parent.mkdir(parents=True)
                    pin.write_bytes(b'v0.2.1\n')
                for name in ('install.sh', 'S99keenproxy'):
                    (tools / name).write_text('fixture controller\n')
                if native:
                    (tools / 'keenproxy.openwrt').write_text('native controller\n')
                else:
                    # An old source tag must not publish a stale native output.
                    (dist / 'keenproxy.openwrt').write_text('stale output\n')
                (tools / 'bootstrap.sh').write_text('tagged bootstrap\n')
                if not with_sources:
                    (dist / 'bootstrap.sh').write_text('stale output\n')
                    (dist / 'keenproxy.spdx.json').write_text('stale output\n')
                # The generator is external tooling; its own output is checked separately.
                generator = tools / 'generate-sbom.sh'
                generator.write_text('#!/bin/sh\nprintf "sbom %s\\n" "$3" > "$2"\n')
                generator.chmod(0o755)
                binaries = {f'keenproxy-{variant}linux-{arch}'
                            for variant in ('', 'lite-')
                            for arch in ('amd64', '386', 'armv5', 'arm64', 'mipsle', 'mipsbe')}
                for name in binaries:
                    (dist / name).write_text('fixture binary\n')
                # Only external build tools are simulated; hashing and archives are real.
                boundary = r'''
set -eu
export RELEASE_TAG=v1.2.3
export RELEASE_ARCHITECTURES='amd64 386 armv5 arm64 mipsle mipsbe'
export GH_REPO=example/fixture
export TMPDIR="$PWD"
git() {
    case "$1" in
        archive) tar -cf - --files-from /dev/null ;;
        ls-tree) printf 'version.txt\0' ;;
        show) printf '2026-01-01T00:00:00Z\n' ;;
        rev-parse) printf '0000000000000000000000000000000000000000\n' ;;
        *) return 2 ;;
    esac
}
go() { printf 'fixture go identity\n'; }
node() { printf 'fixture node identity\n'; }
npm() { printf 'fixture npm identity\n'; }
make() { printf 'fixture protocol tags\n'; }
'''
                package = release_step('Package source, notices, and build identity')
                result = subprocess.run(['bash', '-ec', boundary + '\n' + package],
                                        env=dict(os.environ, RELEASE_BOOTSTRAP=str(with_sources).lower(),
                                                 RELEASE_SBOM=str(with_sources).lower()),
                                        cwd=root, capture_output=True, text=True, timeout=20)
                self.assertEqual(result.returncode, 0, result.stderr)
                with tarfile.open(dist / 'keenproxy-notices.tar.gz') as notices:
                    expected_notices = {'LICENSE', 'THIRD_PARTY_NOTICES.md', 'LICENSES'}
                    if with_sources:
                        expected_notices.add('PRESET_SOURCES.md')
                        expected_notices.add('internal/catalog/presets.version')
                        self.assertEqual(notices.extractfile('internal/catalog/presets.version').read(), b'v0.2.1\n')
                    self.assertEqual(set(notices.getnames()), expected_notices)
                checksums = {}
                for line in (dist / 'SHA256SUMS').read_text().splitlines():
                    digest, name = line.split()
                    checksums[name] = digest
                    self.assertEqual(digest, hashlib.sha256((dist / name).read_bytes()).hexdigest())
                expected = binaries | {'install.sh', 'S99keenproxy', 'keenproxy-source.tar.gz',
                                       'keenproxy-notices.tar.gz', 'BUILD_INFO.txt'}
                if native:
                    expected.add('keenproxy.openwrt')
                if with_sources:
                    expected.add('bootstrap.sh')
                    expected.add('keenproxy.spdx.json')
                    self.assertEqual((dist / 'bootstrap.sh').read_bytes(), (tools / 'bootstrap.sh').read_bytes())
                    self.assertEqual((dist / 'keenproxy.spdx.json').read_text(), 'sbom v1.2.3\n')
                else:
                    self.assertFalse((dist / 'bootstrap.sh').exists())
                    self.assertFalse((dist / 'keenproxy.spdx.json').exists())
                self.assertEqual(set(checksums), expected)


@unittest.skipUnless(sys.platform == 'linux' and shutil.which('jq'),
                     'publication uses GNU sha256sum and jq')
class ReleasePublicationTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.local = self.root / 'dist'
        self.local.mkdir()
        self.remote = self.root / 'remote'
        self.remote.mkdir()
        self.names = {
            f'keenproxy-{variant}linux-{arch}'
            for variant in ('', 'lite-')
            for arch in ('amd64', '386', 'armv5', 'arm64', 'mipsle', 'mipsbe')
        } | {'keenproxy-source.tar.gz', 'keenproxy-notices.tar.gz', 'install.sh',
             'S99keenproxy', 'keenproxy.openwrt', 'bootstrap.sh', 'BUILD_INFO.txt',
             'keenproxy.spdx.json'}
        self.revision = 'a' * 40
        for name in self.names:
            (self.local / name).write_text(name + '\n')
        (self.local / 'BUILD_INFO.txt').write_text(f'Version: v1.2.3\nCommit: {self.revision}\n')
        (self.local / 'SHA256SUMS').write_text(''.join(
            f'{hashlib.sha256((self.local / name).read_bytes()).hexdigest()}  {name}\n'
            for name in sorted(self.names)))
        self.names.add('SHA256SUMS')
        tools = self.root / 'tools'
        tools.mkdir()
        (tools / 'update-presets.py').write_text('''import os
from pathlib import Path
import sys

root = Path(os.environ['TEST_ROOT'])
(root / 'catalog-checked').touch()
assert (root / 'remote/SHA256SUMS').is_file()
if os.environ['TAG_MOVED_ON_CATALOG'] == 'true':
    (root / 'tag-moved').touch()
assert sys.argv[1:] == ['--check']
pin = Path('internal/catalog/presets.version').read_text().strip()
if pin != os.environ['TEST_CATALOG_LATEST']:
    sys.exit('stale tagged catalog')
''')
        catalog = self.root / 'release-source/internal/catalog'
        catalog.mkdir(parents=True)
        (catalog / 'presets.version').write_text('v0.5.0\n')
        (self.root / 'packaging-ci').mkdir()
        shutil.copyfile(PACKAGE_ASSETS, self.root / 'packaging-ci/package-assets.py')
        (self.root / 'packaging').mkdir()
        (self.root / 'packaging/architectures.txt').write_text(PACKAGE_TABLE)

    def publish(self, *, recovery=False, failed_upload='', tag_moved=False,
                tag_moved_on_verify=False, historical=False, native=True, latest='v1.2.2',
                highest=None, latest_assets=('install.sh',), latest_error='',
                catalog_latest='v0.5.0', tag_moved_on_catalog=False, preflight=False,
                packages=False, restore_keys=False, release_list=None):
        boundary = r'''
set -euo pipefail
export RELEASE_ID=42 RELEASE_TAG=v1.2.3 GH_REPO=example/fixture GH_TOKEN=test
endpoint="repos/$GH_REPO/releases/$RELEASE_ID"
git() {
    [[ "$PWD" == "$TEST_ROOT/release-source" && "$*" == 'rev-parse HEAD' ]] || return 2
    echo "$RELEASE_REVISION"
}
gh() {
    if [[ "$PUBLISH_MODE" == --preflight ]]; then touch "$TEST_ROOT/gh-called"; return 2; fi
    case "$2" in
        "$endpoint")
            jq -n --arg sha "$RELEASE_REVISION" --argjson recovery "$RELEASE_RECOVERY" \
                '{tag_name:"v1.2.3",target_commitish:$sha,draft:($recovery|not),prerelease:false}' ;;
        "repos/$GH_REPO/releases/latest")
            [[ "$GH_TOKEN" == test && "$#" == 2 ]] || return 2
            if [[ "$LATEST_ERROR" == release || -z "$TEST_LATEST" ]]; then return 1; fi
            jq -n --arg tag "$TEST_LATEST" '{id:17,tag_name:$tag,draft:false,prerelease:false,assets:[]}' ;;
        repos/*/commits/refs/tags/v1.2.3)
            if [[ "$TAG_MOVED" == true || -f "$TEST_ROOT/tag-moved" ]]; then
                echo different
            else
                echo "$RELEASE_REVISION"
            fi ;;
        -H)
            id=${4##*/}
            for path in "$TEST_ROOT"/remote/*; do
                if [[ "$(basename "$path" | cksum | cut -d' ' -f1)" == "$id" ]]; then
                    cat "$path"
                    return
                fi
            done
            return 2 ;;
        --paginate)
            if [[ "$4" == "repos/$GH_REPO/releases?per_page=100" ]]; then
                if [[ -n "$TEST_RELEASE_LIST" ]]; then
                    printf '%s\n' "$TEST_RELEASE_LIST"
                    return
                fi
                jq -n --arg latest "$TEST_LATEST" --arg highest "$TEST_HIGHEST" '
                    [[{tag_name:"v1.2.3",draft:true,prerelease:false},
                      {tag_name:"v30.0.0-rc.1",draft:false,prerelease:true}],
                     ([$latest,$highest] | unique | map(select(length > 0) |
                        {tag_name:.,draft:false,prerelease:false}))]'
                return
            fi
            if [[ "$4" == "repos/$GH_REPO/releases/17/assets?per_page=100" ]]; then
                [[ "$GH_TOKEN" == test && "$*" == "api --paginate --slurp $4" ]] || return 2
                if [[ "$LATEST_ERROR" == assets ]]; then return 1; fi
                if [[ "$LATEST_ERROR" == invalid-assets ]]; then echo '[null]'; return; fi
                if [[ "$LATEST_ERROR" == promotion && -f "$TEST_ROOT/catalog-checked" ]]; then return 1; fi
                jq -n --argjson names "$LATEST_ASSETS" '
                    ($names | map({name:.,state:"uploaded"})) | [.[0:1], .[1:]]'
                return
            fi
            [[ "$4" == "$endpoint/assets?per_page=100" ]]
            if [[ "$TAG_MOVED_ON_VERIFY" == true && -f "$TEST_ROOT/remote/SHA256SUMS" ]]; then
                touch "$TEST_ROOT/tag-moved"
            fi
            (
                shopt -s nullglob
                 for path in "$TEST_ROOT"/remote/*; do
                     hash=$(sha256sum "$path")
                     id=$(basename "$path" | cksum | cut -d' ' -f1)
                     jq -n --arg name "${path##*/}" --arg digest "sha256:${hash%% *}" \
                         --argjson id "$id" '{id:$id,name:$name,digest:$digest,state:"uploaded"}'
                done
             ) | jq -s '[.[:20], .[20:]]' ;;
        --method)
            [[ "$3" == PATCH && "$4" == "$endpoint" ]]
            [[ "$RELEASE_RECOVERY" == false ]]
            printf '%s\n' "$8" > "$TEST_ROOT/make-latest"
            ls "$TEST_ROOT/remote" > "$TEST_ROOT/published" ;;
        *) return 2 ;;
    esac
}
curl() {
    local arg name=
    for arg in "$@"; do
        case "$arg" in
            https://uploads.github.com/"$endpoint"/assets\?name=*) name=${arg##*=} ;;
        esac
    done
    [[ -n "$name" && ! -e "$TEST_ROOT/remote/$name" ]] || return 2
    if [[ "$name" != "$FAILED_UPLOAD" ]]; then cp "$name" "$TEST_ROOT/remote/$name"; fi
}
source "$PUBLISH_SCRIPT" "$TEST_ROOT/dist" ${PUBLISH_MODE:+"$PUBLISH_MODE"}
'''
        env = dict(os.environ, PUBLISH_SCRIPT=str(PUBLISH), TEST_ROOT=str(self.root),
                   RELEASE_REVISION=self.revision, RELEASE_RECOVERY=str(recovery).lower(),
                   RELEASE_NATIVE=str(native and not historical).lower(),
                   RELEASE_BOOTSTRAP=str(not historical).lower(),
                   RELEASE_SBOM=str(not historical).lower(),
                   RELEASE_ENTWARE_CONTROLLER=str(not historical).lower(),
                   RELEASE_ARCHITECTURES='arm64 mipsle' if historical else 'amd64 386 armv5 arm64 mipsle mipsbe',
                   FAILED_UPLOAD=failed_upload, TAG_MOVED=str(tag_moved).lower(),
                    TAG_MOVED_ON_VERIFY=str(tag_moved_on_verify).lower(),
                    TAG_MOVED_ON_CATALOG=str(tag_moved_on_catalog).lower(),
                    TEST_LATEST=latest, TEST_CATALOG_LATEST=catalog_latest,
                    TEST_HIGHEST=latest if highest is None else highest,
                    TEST_RELEASE_LIST=json.dumps([release_list]) if release_list is not None else '',
                    LATEST_ASSETS=json.dumps(latest_assets), LATEST_ERROR=latest_error,
                    RELEASE_PACKAGES=str(packages).lower(),
                    GITHUB_OUTPUT=str(self.root / 'outputs'),
                    PUBLISH_MODE='--preflight' if preflight else
                    '--restore-package-assets' if restore_keys else '')
        return subprocess.run(['bash', '-c', boundary], env=env, cwd=self.root,
                              capture_output=True, text=True, timeout=20)

    def test_draft_stays_private_when_upload_incomplete_then_resumes(self):
        result = self.publish(failed_upload='SHA256SUMS')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('SHA256SUMS is missing after upload', result.stderr)
        self.assertFalse((self.root / 'published').exists())

        result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(set((self.root / 'published').read_text().splitlines()), self.names)
        self.assertEqual((self.root / 'make-latest').read_text().strip(), 'make_latest=true')

    def add_package_assets(self):
        output = self.root / 'keenproxy-packages'
        for directory, names in (('feed', PACKAGE_FEED), ('keys', PACKAGE_KEYS)):
            (output / directory).mkdir(parents=True)
            for name in names:
                (output / directory / name).write_text(f'tagged release asset: {name}\n')
        (self.local / 'package-install.sh').write_text('tagged release asset: package-install.sh\n')
        step = release_step('Add signed packages, public keys, and installer to release checksums')
        result = subprocess.run(['bash', '-euc', step], env=dict(
            os.environ, RELEASE_TAG='v1.2.3', RUNNER_TEMP=str(self.root)), cwd=self.root,
            capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.names.update(PACKAGE_FEED | PACKAGE_KEYS | {'package-install.sh'})

    def test_opt_in_publishes_all_checksummed_package_assets(self):
        self.add_package_assets()
        skipped = self.publish()
        self.assertNotEqual(skipped.returncode, 0)
        self.assertEqual(list(self.remote.iterdir()), [])
        result = self.publish(packages=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(set((self.root / 'published').read_text().splitlines()), self.names)

    def test_latest_feed_blocks_unsigned_draft_but_allows_signed_retry(self):
        # GitHub Latest can differ from the highest published stable tag.
        current = dict(latest='v1.2.1', highest='v1.2.2',
                       latest_assets=('install.sh', 'Packages.gz', 'Packages.sig', 'packages-x86_64.adb'))
        result = self.publish(**current)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('GitHub Latest has package feed assets', result.stderr)
        self.assertFalse((self.root / 'published').exists())
        self.assertEqual(list(self.remote.iterdir()), [])

        self.add_package_assets()
        result = self.publish(packages=True, **current)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / 'make-latest').read_text().strip(), 'make_latest=true')
        self.assertEqual(set((self.root / 'published').read_text().splitlines()), self.names)

    def test_cannot_promote_unsigned_draft_when_latest_metadata_is_unavailable(self):
        for error in ('release', 'assets', 'invalid-assets'):
            with self.subTest(error=error):
                result = self.publish(latest_error=error)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('cannot inspect GitHub Latest', result.stderr)
                self.assertFalse((self.root / 'published').exists())
                self.assertEqual(list(self.remote.iterdir()), [])

    def test_malformed_release_metadata_cannot_hide_a_signed_latest_feed(self):
        stable = dict(tag_name='v1.2.2', draft=False, prerelease=False)
        cases = (
            ('draft string false', dict(stable, draft='false')),
            ('prerelease string false', dict(stable, prerelease='false')),
            ('draft number', dict(stable, draft=0)),
            ('missing prerelease', dict(tag_name='v1.2.2', draft=True)),
            ('non-string tag on draft', dict(stable, tag_name=123, draft=True)),
            ('null record', None),
        )
        for label, record in cases:
            with self.subTest(label=label):
                result = self.publish(release_list=[record], latest_assets=('install.sh', 'Packages.sig'))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('cannot inspect published releases', result.stderr)
                self.assertFalse((self.root / 'published').exists())
                self.assertEqual(list(self.remote.iterdir()), [])

    def test_unsigned_draft_can_become_the_first_stable_release(self):
        result = self.publish(latest='')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / 'make-latest').read_text().strip(), 'make_latest=true')
        self.assertEqual(set((self.root / 'published').read_text().splitlines()), self.names)

    def test_latest_metadata_failure_after_upload_still_blocks_promotion(self):
        result = self.publish(latest_error='promotion')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('cannot inspect GitHub Latest', result.stderr)
        self.assertEqual({path.name for path in self.remote.iterdir()}, self.names)
        self.assertFalse((self.root / 'published').exists())

    def test_draft_rejects_an_extra_remote_asset(self):
        (self.remote / 'unreviewed').write_text('unexpected\n')
        self.add_package_assets()
        result = self.publish(packages=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('draft contains unexpected assets', result.stderr)
        self.assertEqual({path.name for path in self.remote.iterdir()}, {'unreviewed'})
        self.assertFalse((self.root / 'published').exists())

    def test_draft_stays_private_when_a_signed_package_upload_is_missing(self):
        self.add_package_assets()
        current = dict(latest_assets=('install.sh', 'Packages.gz', 'Packages.sig', 'Packages.rsa'))
        result = self.publish(packages=True, failed_upload='Packages.rsa', **current)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Packages.rsa is missing after upload', result.stderr)
        self.assertFalse((self.root / 'published').exists())
        result = self.publish(packages=True, **current)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(set((self.root / 'published').read_text().splitlines()), self.names)

    def test_repair_reuses_only_keys_matching_the_public_manifest(self):
        original = (self.local / 'SHA256SUMS').read_bytes()
        self.add_package_assets()
        for name in self.names:
            shutil.copyfile(self.local / name, self.remote / name)
        for name in PACKAGE_FEED | PACKAGE_KEYS:
            (self.local / name).unlink()
        (self.local / 'SHA256SUMS').write_bytes(original)
        (self.remote / 'keenproxy.pem').write_text('different public key\n')
        result = self.publish(recovery=True, restore_keys=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / 'outputs').exists())

        (self.local / 'SHA256SUMS').write_bytes(original)
        (self.remote / 'keenproxy.pem').unlink()
        result = self.publish(recovery=True, restore_keys=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / 'outputs').exists())

        (self.local / 'SHA256SUMS').write_bytes(original)
        (self.remote / 'keenproxy.pem').write_text('tagged release asset: keenproxy.pem\n')
        result = self.publish(recovery=True, restore_keys=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / 'outputs').read_text(), 'enabled=true\n')
        self.assertEqual((self.local / 'SHA256SUMS').read_bytes(),
                         (self.remote / 'SHA256SUMS').read_bytes())
        result = self.publish(recovery=True, packages=True, latest_error='release')
        self.assertEqual(result.returncode, 0, result.stderr)
        (self.remote / 'Packages.rsa').unlink()
        result = self.publish(recovery=True, packages=True, latest_error='release')
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.remote / 'Packages.rsa').exists())
        self.assertFalse((self.root / 'published').exists())

    def test_repair_keeps_a_package_capable_but_unsigned_release_unchanged(self):
        original = (self.local / 'SHA256SUMS').read_bytes()
        (self.local / 'package-install.sh').write_text('unpublished tagged installer\n')
        (self.remote / 'SHA256SUMS').write_bytes(original)
        result = self.publish(recovery=True, restore_keys=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / 'outputs').read_text(), 'enabled=false\n')
        self.assertEqual((self.local / 'SHA256SUMS').read_bytes(), original)
        self.assertFalse((self.remote / 'package-install.sh').exists())

    def test_stale_catalog_blocks_promotion_with_retained_assets(self):
        for name in self.names:
            shutil.copyfile(self.local / name, self.remote / name)

        result = self.publish(catalog_latest='v0.6.0')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('stale tagged catalog', result.stderr)
        self.assertTrue((self.root / 'catalog-checked').exists())
        self.assertFalse((self.root / 'published').exists())

    def test_draft_rechecks_tag_after_catalog_verification(self):
        result = self.publish(tag_moved_on_catalog=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('tag no longer points', result.stderr)
        self.assertTrue((self.root / 'catalog-checked').exists())
        self.assertFalse((self.root / 'published').exists())

    def test_older_draft_does_not_become_latest(self):
        result = self.publish(highest='v1.10.0',
                              latest_assets=('install.sh', 'Packages.gz', 'Packages.sig'))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / 'make-latest').read_text().strip(), 'make_latest=false')

    def test_recovery_never_republishes_or_overwrites(self):
        (self.remote / 'install.sh').write_text('different payload\n')
        result = self.publish(recovery=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(set(path.name for path in self.remote.iterdir()), {'install.sh'})
        self.assertEqual((self.remote / 'install.sh').read_text(), 'different payload\n')
        self.assertFalse((self.root / 'published').exists())

        (self.remote / 'install.sh').write_bytes((self.local / 'install.sh').read_bytes())
        result = self.publish(recovery=True, catalog_latest='v0.6.0')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(set(path.name for path in self.remote.iterdir()), self.names)
        self.assertFalse((self.root / 'published').exists())
        self.assertFalse((self.root / 'catalog-checked').exists())

    def test_repair_rechecks_tag_after_remote_verification(self):
        result = self.publish(recovery=True, tag_moved_on_verify=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('tag no longer points', result.stderr)
        self.assertEqual({path.name for path in self.remote.iterdir()}, self.names)
        self.assertFalse((self.root / 'published').exists())

    def test_draft_rejects_payload_without_openwrt_controller(self):
        (self.local / 'keenproxy.openwrt').unlink()
        checksums = self.local / 'SHA256SUMS'
        checksums.write_text(''.join(line + '\n' for line in checksums.read_text().splitlines()
                                     if line.split()[1] != 'keenproxy.openwrt'))

        result = self.publish(native=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('draft releases require keenproxy.openwrt', result.stderr)
        self.assertEqual(list(self.remote.iterdir()), [])
        self.assertFalse((self.root / 'published').exists())

    def test_repair_accepts_tagged_historical_layout(self):
        historical = {name for name in self.names
                      if not name.endswith(('-386', '-amd64', '-armv5', '-mipsbe', '.openwrt'))}
        historical.remove('S99keenproxy')
        historical.remove('bootstrap.sh')
        historical.remove('keenproxy.spdx.json')
        checksums = self.local / 'SHA256SUMS'
        checksums.write_text(''.join(line + '\n' for line in checksums.read_text().splitlines()
                                     if line.split()[1] in historical))

        result = self.publish(recovery=True, historical=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual({path.name for path in self.remote.iterdir()}, historical)
        self.assertFalse((self.root / 'published').exists())

    def test_preflight_checks_payload_without_github_calls(self):
        result = self.publish(preflight=True)
        self.assertEqual(result.returncode, 0, result.stderr)

        (self.local / 'keenproxy-linux-arm64').write_text('different payload\n')
        result = self.publish(preflight=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('keenproxy-linux-arm64: FAILED', result.stdout)
        self.assertFalse((self.root / 'gh-called').exists())
        self.assertEqual(list(self.remote.iterdir()), [])

    def test_moved_tag_blocks_upload(self):
        result = self.publish(tag_moved=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('tag no longer points', result.stderr)
        self.assertEqual(list(self.remote.iterdir()), [])

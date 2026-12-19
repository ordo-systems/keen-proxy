"""Exercise release packaging and the publish transaction without GitHub writes."""
import contextlib
import gzip
import hashlib
import http.client
import importlib.util
import io
import json
import os
import shutil
import ssl
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import threading
import unittest
import urllib.parse

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github/workflows/release.yml'
PUBLISH = ROOT / 'tools/publish-release-assets.sh'
PACKAGE_ASSETS = ROOT / 'packaging-ci/package-assets.py'
PACKAGE_KEY_TOOL = ROOT / 'packaging-ci/package-keys.py'
PACKAGE_INTEGRITY = ROOT / 'packaging-ci/package-integrity.py'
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
    def run_signing(self, tmp, *, usign_public, tagged=None, output_pub=None, output_pem=None,
                    omit_pub=False, omit_pem=False):
        root = Path(tmp)
        (root / 'packaging-ci').mkdir(parents=True)
        shutil.copyfile(PACKAGE_KEY_TOOL, root / 'packaging-ci/package-keys.py')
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
test "$(cat "$KEENPROXY_APK_PRIVATE_KEY")" = fixture-apk-private
cp "$KEENPROXY_USIGN_PUBLIC_KEY" "$GITHUB_WORKSPACE/seen-pub"
printf '%s\n' "$KEENPROXY_APK_PRIVATE_KEY" > "$GITHUB_WORKSPACE/key-path"
touch "$GITHUB_WORKSPACE/builder-ran"
mkdir -p "$3/keys"
if [ -e "$GITHUB_WORKSPACE/builder-pub" ]; then
    cp "$GITHUB_WORKSPACE/builder-pub" "$3/keys/keenproxy.pub"
fi
if [ -e "$GITHUB_WORKSPACE/builder-pem" ]; then
    cp "$GITHUB_WORKSPACE/builder-pem" "$3/keys/keenproxy.pem"
fi
''')
        if not omit_pub:
            (root / 'builder-pub').write_bytes(
                b'fixture-usign-public\n' if output_pub is None else output_pub)
        if not omit_pem:
            (root / 'builder-pem').write_bytes(
                b'fixture-apk-public\n' if output_pem is None else output_pem)
        if tagged is None:
            pub = hashlib.sha256(b'fixture-usign-public\n').hexdigest()
            pem = hashlib.sha256(b'fixture-apk-public\n').hexdigest()
            tagged = f'trusted_pub_sha256={pub}\ntrusted_pem_sha256={pem}\n'
        tools = root / 'release-source/tools'
        tools.mkdir(parents=True)
        (tools / 'package-install.sh').write_text(tagged)
        step = release_step('Sign packages from the retained release binaries')
        result = subprocess.run(['bash', '-euc', step], env=dict(
            os.environ, RELEASE_TAG='v1.2.3', GITHUB_WORKSPACE=tmp, RUNNER_TEMP=tmp,
            USIGN_SECRET='fixture-usign-secret', USIGN_PUBLIC=usign_public,
            APK_PRIVATE='fixture-apk-private'), cwd=untrusted.parent, capture_output=True,
            text=True, timeout=10)
        return root, result

    def test_signing_cannot_execute_the_builder_in_the_tagged_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, result = self.run_signing(tmp, usign_public='fixture-usign-public')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((root / 'builder-ran').exists())
            self.assertEqual((root / 'seen-pub').read_bytes(), b'fixture-usign-public\n')
            self.assertFalse((root / 'untrusted-ran').exists())
            self.assertFalse(Path((root / 'key-path').read_text().strip()).exists())

    def test_signing_serializes_public_key_with_exactly_one_terminal_lf(self):
        for label, value in (('no terminal LF', 'fixture-usign-public'),
                             ('one terminal LF', 'fixture-usign-public\n')):
            with self.subTest(label), tempfile.TemporaryDirectory() as tmp:
                root, result = self.run_signing(tmp, usign_public=value)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual((root / 'seen-pub').read_bytes(), b'fixture-usign-public\n')

    def test_signing_rejects_unconfirmed_or_malformed_pins_before_signing(self):
        pub = hashlib.sha256(b'fixture-usign-public\n').hexdigest()
        pem = hashlib.sha256(b'fixture-apk-public\n').hexdigest()
        cases = (
            ('unconfirmed PEM',
             f'trusted_pub_sha256={pub}\ntrusted_pem_sha256=UNCONFIRMED\n',
             'trusted_pem_sha256 is UNCONFIRMED'),
            ('unconfirmed pub',
             f'trusted_pub_sha256=UNCONFIRMED\ntrusted_pem_sha256={pem}\n',
             'trusted_pub_sha256 is UNCONFIRMED'),
            ('uppercase pub',
             f'trusted_pub_sha256={pub.upper()}\ntrusted_pem_sha256={pem}\n',
             'trusted_pub_sha256 must be 64 lowercase hex digits'),
            ('empty pub',
             f'trusted_pub_sha256=\ntrusted_pem_sha256={pem}\n',
             'trusted_pub_sha256 must be 64 lowercase hex digits'),
            ('short PEM',
             f'trusted_pub_sha256={pub}\ntrusted_pem_sha256=abc\n',
             'trusted_pem_sha256 must be 64 lowercase hex digits'),
            ('missing pub pin', f'trusted_pem_sha256={pem}\n',
             'Missing trusted_pub_sha256'),
            ('missing PEM pin', f'trusted_pub_sha256={pub}\n',
             'Missing trusted_pem_sha256'),
            ('duplicate pub pin',
             f'trusted_pub_sha256={pub}\ntrusted_pub_sha256={pub}\ntrusted_pem_sha256={pem}\n',
             'Duplicate trusted_pub_sha256'),
        )
        for label, tagged, message in cases:
            with self.subTest(label), tempfile.TemporaryDirectory() as tmp:
                root, result = self.run_signing(
                    tmp, usign_public='fixture-usign-public', tagged=tagged)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertFalse((root / 'builder-ran').exists())

    def test_signing_rejects_public_key_mismatch_and_double_lf_before_signing(self):
        cases = (
            ('mismatched input', 'different-public-key',
             'does not match tagged trusted_pub_sha256'),
            ('two terminal LFs', 'fixture-usign-public\n\n', 'at most one LF'),
        )
        for label, value, message in cases:
            with self.subTest(label), tempfile.TemporaryDirectory() as tmp:
                root, result = self.run_signing(tmp, usign_public=value)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertFalse((root / 'builder-ran').exists())

    def test_signing_rejects_post_signing_key_output_mismatches(self):
        cases = (
            ('pub output', b'different-pub\n', b'fixture-apk-public\n',
             False, False, 'does not match tagged trusted_pub_sha256'),
            ('PEM output', b'fixture-usign-public\n', b'different-pem\n',
             False, False, 'does not match tagged trusted_pem_sha256'),
            ('empty PEM output', b'fixture-usign-public\n', b'',
             False, False, 'pem public key is empty'),
            ('missing pub output', None, None,
             True, False, 'pub public key is not a regular file'),
            ('missing PEM output', None, None,
             False, True, 'pem public key is not a regular file'),
        )
        for label, out_pub, out_pem, omit_pub, omit_pem, message in cases:
            with self.subTest(label), tempfile.TemporaryDirectory() as tmp:
                root, result = self.run_signing(
                    tmp, usign_public='fixture-usign-public',
                    output_pub=out_pub, output_pem=out_pem,
                    omit_pub=omit_pub, omit_pem=omit_pem)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertTrue((root / 'builder-ran').exists())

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


@unittest.skipUnless(shutil.which('openssl'), 'package integrity fixtures use disposable OpenSSL keys')
class PackageIntegrityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.key_root = Path(tmp.name)
        cls.private_key = cls.key_root / 'apk.key'
        cls.pem = cls.key_root / 'keenproxy.pem'
        subprocess.run(['openssl', 'genrsa', '-out', str(cls.private_key), '2048'],
                       check=True, capture_output=True, timeout=30)
        subprocess.run(['openssl', 'rsa', '-in', str(cls.private_key), '-pubout',
                        '-out', str(cls.pem)], check=True, capture_output=True, timeout=30)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.table = self.root / 'architectures.txt'
        self.table.write_text(PACKAGE_TABLE)
        self.bin_dir = self.root / 'bin'
        self.bin_dir.mkdir()

    def make_tools(self):
        usign = self.bin_dir / 'usign'
        usign.write_text(f'#!{sys.executable}\n' + textwrap.dedent('''\
import hashlib
import sys
from pathlib import Path
args = sys.argv[1:]
if not args or args[0] != '-V':
    sys.exit(2)
def value(flag):
    if flag not in args:
        raise SystemExit(2)
    return args[args.index(flag) + 1]
pub = Path(value('-p'))
msg = Path(value('-m'))
sig = Path(value('-x'))
expected = b'usign-fixture:' + hashlib.sha256(pub.read_bytes() + msg.read_bytes()).hexdigest().encode()
if sig.read_bytes() != expected:
    print('usign fixture: signature verification failed', file=sys.stderr)
    sys.exit(1)
'''))
        usign.chmod(0o755)
        apk = self.bin_dir / 'apk'
        apk.write_text(f'#!{sys.executable}\n' + textwrap.dedent('''\
import hashlib
import json
import sys
from pathlib import Path
args = sys.argv[1:]
if len(args) < 3 or args[0] != '--keys-dir':
    sys.exit(2)
keys = Path(args[1])
rest = args[2:]
if rest[0] == 'verify' and len(rest) == 2:
    path = Path(rest[1])
    raw = path.read_bytes()
    header, sep, body = raw.partition(b'\\n')
    expected = b'APK-FIXTURE-SIG:' + hashlib.sha256(
        (keys / 'keenproxy.pem').read_bytes() + body).hexdigest().encode()
    if not sep or header != expected:
        print(f'apk fixture: untrusted signature: {path.name}', file=sys.stderr)
        sys.exit(1)
    sys.exit(0)
if rest[0] == 'adbdump' and len(rest) == 4 and rest[1:3] == ['--format', 'json']:
    raw = Path(rest[3]).read_bytes()
    body = raw
    if raw.startswith(b'APK-FIXTURE-SIG:'):
        _header, _sep, body = raw.partition(b'\\n')
    sys.stdout.buffer.write(body)
    sys.exit(0)
if rest[0] == 'mkndx' and len(rest) >= 6 and rest[1] == '--pkgname-spec' and rest[3] == '--output':
    spec = rest[2]
    output = Path(rest[4])
    packages = []
    for file in rest[5:]:
        raw = Path(file).read_bytes()
        header, sep, body = raw.partition(b'\\n')
        expected = b'APK-FIXTURE-SIG:' + hashlib.sha256(
            (keys / 'keenproxy.pem').read_bytes() + body).hexdigest().encode()
        if not sep or header != expected:
            print(f'apk fixture: untrusted package: {file}', file=sys.stderr)
            sys.exit(1)
        entry = dict(json.loads(body)['info'])
        entry['hashes'] = hashlib.sha256(raw).hexdigest()
        packages.append(entry)
    packages.sort(key=lambda entry: (entry.get('name', ''), entry.get('version', ''), entry.get('arch', '')))
    document = {'pkgname-spec': spec, 'packages': packages}
    output.write_bytes(json.dumps(document, sort_keys=True).encode())
    sys.exit(0)
sys.exit(2)
'''))
        apk.chmod(0o755)

    def signed(self, body):
        header = b'APK-FIXTURE-SIG:' + hashlib.sha256(self.pem.read_bytes() + body).hexdigest().encode()
        return header + b'\n' + body

    def sign_rsa(self, feed, index):
        index_path = self.root / 'Packages.index'
        index_path.write_bytes(index)
        subprocess.run(['openssl', 'dgst', '-sha256', '-sign', str(self.private_key),
                        '-out', str(feed / 'Packages.rsa'), str(index_path)],
                       check=True, capture_output=True, timeout=30)

    def write_index(self, feed, keys, index):
        pub = (keys / 'keenproxy.pub').read_bytes()
        (feed / 'Packages.gz').write_bytes(gzip.compress(index, mtime=0))
        (feed / 'Packages.sig').write_bytes(
            b'usign-fixture:' + hashlib.sha256(pub + index).hexdigest().encode())
        self.sign_rsa(feed, index)

    def build_output(self, apk_document=None):
        output = self.root / 'packages'
        feed = output / 'feed'
        keys = output / 'keys'
        feed.mkdir(parents=True)
        keys.mkdir()
        pub = b'fixture usign public\n'
        (keys / 'keenproxy.pub').write_bytes(pub)
        (keys / 'keenproxy.pem').write_bytes(self.pem.read_bytes())
        records = []
        rows = [line.split() for line in PACKAGE_TABLE.splitlines()
                if line.strip() and not line.startswith('#')]
        for _suffix, arch, platform in rows:
            if platform not in {'entware', 'openwrt', 'openwrt24'}:
                continue
            for package in ('keenproxy', 'keenproxy-lite'):
                name = f'{package}_1.2.3-1_{arch}.ipk'
                body = f'fixture ipk {name}\n'.encode()
                (feed / name).write_bytes(body)
                records.append(
                    f'Package: {package}\nVersion: 1.2.3-1\nArchitecture: {arch}\n'
                    f'Filename: {name}\nSize: {len(body)}\n'
                    f'SHA256sum: {hashlib.sha256(body).hexdigest()}\n\n'.encode())
        self.write_index(feed, keys, b''.join(records))
        packages = []
        for name in sorted(name for name in PACKAGE_FEED if name.endswith('.apk')):
            package = 'keenproxy-lite' if name.startswith('keenproxy-lite-') else 'keenproxy'
            info = {
                'name': package,
                'version': '1.2.3-r1',
                'arch': 'x86_64',
                'description': f'fixture {package}',
                'depends': [],
            }
            body = json.dumps({'info': info}, sort_keys=True).encode()
            raw = self.signed(body)
            (feed / name).write_bytes(raw)
            packages.append(dict(info, hashes=hashlib.sha256(raw).hexdigest()))
        document = apk_document if apk_document is not None else {
            'description': '',
            'pkgname-spec': '${name}-${version}-${arch}.apk',
            'packages': packages,
        }
        (feed / 'packages-x86_64.adb').write_bytes(
            self.signed(json.dumps(document, sort_keys=True).encode()))
        return output

    def run_integrity(self, args):
        env = dict(os.environ, PATH=str(self.bin_dir) + os.pathsep + os.environ['PATH'])
        return subprocess.run([sys.executable, '-I', str(PACKAGE_INTEGRITY)] + args,
                              cwd=self.root, env=env, capture_output=True, text=True, timeout=30)

    def test_valid_signed_payload_verifies_and_binds_staged_bytes(self):
        self.make_tools()
        output = self.build_output()
        result = self.run_integrity(['verify', 'v1.2.3', str(self.table), str(output)])
        self.assertEqual(result.returncode, 0, result.stderr)
        digest = result.stdout.strip()
        self.assertRegex(digest, r'^[0-9a-f]{64}$')
        staged = self.root / 'staged'
        staged.mkdir()
        for path in list((output / 'feed').iterdir()) + list((output / 'keys').iterdir()):
            shutil.copyfile(path, staged / path.name)
        result = self.run_integrity(['digest', 'v1.2.3', str(self.table), str(staged), '--staged'])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), digest)
        (staged / 'Packages.gz').write_bytes(b'changed bytes\n')
        result = self.run_integrity(['digest', 'v1.2.3', str(self.table), str(staged), '--staged'])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotEqual(result.stdout.strip(), digest)
        (staged / 'Packages.gz').unlink()
        result = self.run_integrity(['digest', 'v1.2.3', str(self.table), str(staged), '--staged'])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('missing or not regular', result.stderr)

    def test_corrupt_signatures_with_correct_keys_are_rejected(self):
        for label, target, expected in (
                ('usign index signature', 'Packages.sig', 'usign'),
                ('RSA index signature', 'Packages.rsa', 'openssl dgst'),
                ('APK payload signature', 'keenproxy-1.2.3-r1-x86_64.apk', 'apk --keys-dir'),
                ('APK index signature', 'packages-x86_64.adb', 'apk --keys-dir')):
            with self.subTest(label):
                root = self.root / label.replace(' ', '-')
                root.mkdir()
                self.root = root
                self.table = root / 'architectures.txt'
                self.table.write_text(PACKAGE_TABLE)
                self.bin_dir = root / 'bin'
                self.bin_dir.mkdir()
                self.make_tools()
                output = self.build_output()
                feed = output / 'feed'
                if label.endswith('signature') and target.endswith(('.apk', '.adb')):
                    path = feed / target
                    _header, _sep, body = path.read_bytes().partition(b'\n')
                    path.write_bytes(b'APK-FIXTURE-SIG:' + b'0' * 64 + b'\n' + body)
                else:
                    (feed / target).write_bytes(b'corrupt signature\n')
                result = self.run_integrity(['verify', 'v1.2.3', str(self.table), str(output)])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(expected, result.stderr)
                self.assertEqual(result.stdout, '')

    def test_tampered_signed_index_records_are_rejected(self):
        self.make_tools()
        output = self.build_output()
        feed = output / 'feed'
        keys = output / 'keys'
        ipk = feed / 'keenproxy_1.2.3-1_x64-3.2.ipk'
        ipk.write_bytes(ipk.read_bytes() + b'x')
        result = self.run_integrity(['verify', 'v1.2.3', str(self.table), str(output)])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('IPK SHA-256 does not match the signed index', result.stderr)

        self.root = self.root / 'bad-digest'
        self.table = self.root / 'architectures.txt'
        self.root.mkdir()
        self.table.write_text(PACKAGE_TABLE)
        self.bin_dir = self.root / 'bin'
        self.bin_dir.mkdir()
        self.make_tools()
        output = self.build_output()
        feed = output / 'feed'
        keys = output / 'keys'
        index = gzip.decompress((feed / 'Packages.gz').read_bytes())
        good = hashlib.sha256((feed / 'keenproxy_1.2.3-1_x64-3.2.ipk').read_bytes()).hexdigest().encode()
        wrong = (b'0' if good[:1] != b'0' else b'1') + good[1:]
        self.write_index(feed, keys, index.replace(good, wrong, 1))
        result = self.run_integrity(['verify', 'v1.2.3', str(self.table), str(output)])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('IPK SHA-256 does not match the signed index', result.stderr)

    def test_signed_apk_index_must_reference_expected_payloads(self):
        self.make_tools()
        output = self.build_output(apk_document={
            'description': '',
            'pkgname-spec': '${name}-${version}-${arch}.apk',
            'packages': [
                {'name': 'keenproxy', 'version': '9.9.9-r1', 'arch': 'x86_64'},
                {'name': 'keenproxy-lite', 'version': '1.2.3-r1', 'arch': 'x86_64'},
            ],
        })
        result = self.run_integrity(['verify', 'v1.2.3', str(self.table), str(output)])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('unexpected package entry', result.stderr)

    def test_independently_signed_different_payload_same_version_is_rejected(self):
        self.make_tools()
        output = self.build_output()
        feed = output / 'feed'
        target = feed / 'keenproxy-1.2.3-r1-x86_64.apk'
        info = {
            'name': 'keenproxy',
            'version': '1.2.3-r1',
            'arch': 'x86_64',
            'description': 'fixture keenproxy',
            'depends': [],
        }
        body = json.dumps({'info': info, 'content': 'independently signed change'}, sort_keys=True).encode()
        target.write_bytes(self.signed(body))
        result = self.run_integrity(['verify', 'v1.2.3', str(self.table), str(output)])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Signed APK index does not match verified APK payload metadata', result.stderr)
        self.assertEqual(result.stdout, '')


@unittest.skipUnless(shutil.which('openssl'),
                     'public Latest HTTPS fixtures use disposable OpenSSL certificates')
class PublicLatestCheckTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        root = Path(tmp.name)
        cls.key = root / 'server.key'
        cls.cert = root / 'server.crt'
        subprocess.run([
            'openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
            '-keyout', str(cls.key), '-out', str(cls.cert), '-days', '1',
            '-subj', '/CN=127.0.0.1',
            '-addext', 'subjectAltName=IP:127.0.0.1',
            '-addext', 'basicConstraints=critical,CA:TRUE',
        ], check=True, capture_output=True, timeout=30)
        spec = importlib.util.spec_from_file_location('package_integrity_under_test', PACKAGE_INTEGRITY)
        cls.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.module)
        cls.original_base = cls.module.DEFAULT_PUBLIC_BASE_URL

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.addCleanup(setattr, self.module, 'DEFAULT_PUBLIC_BASE_URL', self.original_base)
        self.table = ROOT / 'packaging/architectures.txt'
        self.tag = 'v1.2.3'
        self.assets, self.entware_arches = self.expected_assets()
        self.assertEqual(len(self.assets), 40)
        self.assertEqual(len(self.entware_arches), 6)
        self.assertEqual(sum(1 for name in self.assets if name.endswith('.ipk')), 12)
        self.staged = self.root / 'staged'
        self.staged.mkdir()
        for name in self.assets:
            (self.staged / name).write_bytes(self.content(name))
        (self.staged / 'SHA256SUMS').write_text(''.join(
            f'{hashlib.sha256(self.content(name)).hexdigest()}  {name}\n' for name in self.assets))
        self.requests = []
        self.routes = {}
        self.origin, self.port = self.start_server()
        self.module.DEFAULT_PUBLIC_BASE_URL = (
            f'{self.origin}/owner/repo/releases/latest/download')
        for name in self.assets:
            self.routes[f'/owner/repo/releases/latest/download/{name}'] = (
                302, {'Location': f'/owner/repo/releases/download/{self.tag}/{name}'}, b'')
            self.routes[f'/owner/repo/releases/download/{self.tag}/{name}'] = (
                302, {'Location': f'{self.origin}/objects/SECRETPATH/{name}'
                                  f'?token=TOPSECRET-{name}&X-Amz-Signature=SIGNEDSECRET-{name}'}, b'')
            self.routes[f'/objects/SECRETPATH/{name}'] = (
                200, {'Content-Type': 'application/octet-stream'}, self.content(name))

    @staticmethod
    def content(name):
        return f'staged public content for {name}\n'.encode()

    def expected_assets(self):
        rows = [line.split() for line in self.table.read_text().splitlines()
                if line.strip() and not line.lstrip().startswith('#')]
        indexes = {'Packages.gz', 'Packages.sig', 'Packages.rsa'}
        apk_arches = sorted({arch for _suffix, arch, platform in rows
                             if platform in {'openwrt', 'openwrt25'}})
        indexes.update(f'packages-{arch}.adb' for arch in apk_arches)
        entware_arches = sorted({arch for _suffix, arch, platform in rows
                                 if platform == 'entware'})
        ipks = {f'{package}_{self.tag[1:]}-1_{arch}.ipk'
                for arch in entware_arches for package in ('keenproxy', 'keenproxy-lite')}
        return sorted(indexes | ipks), entware_arches

    def start_server(self):
        test = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(handler):
                parsed = urllib.parse.urlsplit(handler.path)
                test.requests.append({
                    'path': parsed.path,
                    'headers': {key.lower(): value for key, value in handler.headers.items()},
                })
                route = test.routes.get(parsed.path)
                if route is None:
                    handler.send_response(404)
                    handler.send_header('Content-Length', '0')
                    handler.end_headers()
                    return
                status, headers, body = route
                handler.send_response(status)
                for key, value in headers.items():
                    handler.send_header(key, value)
                handler.send_header('Content-Length', str(len(body)))
                handler.end_headers()
                if body:
                    handler.wfile.write(body)

            def log_message(self, _format, *_args):
                pass

        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(self.cert), str(self.key))
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def stop():
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

        self.addCleanup(stop)
        return f'https://127.0.0.1:{server.server_address[1]}', server.server_address[1]

    def trust_cert(self):
        previous = os.environ.get('SSL_CERT_FILE')
        os.environ['SSL_CERT_FILE'] = str(self.cert)

        def restore():
            if previous is None:
                os.environ.pop('SSL_CERT_FILE', None)
            else:
                os.environ['SSL_CERT_FILE'] = previous

        self.addCleanup(restore)

    def assert_sanitized_hops(self, chain):
        self.assertTrue(chain)
        for hop in chain:
            self.assertEqual(set(hop), {'scheme', 'host', 'status'})
            self.assertEqual(hop['scheme'], 'https')
            self.assertEqual(hop['host'], '127.0.0.1')
            self.assertIn(hop['status'], (None, 200, 302, 404, 500))

    def assert_no_sensitive_evidence(self, payload):
        rendered = json.dumps(payload)
        for secret in ('TOPSECRET', 'SIGNEDSECRET', 'SECRETPATH', 'X-Amz-Signature',
                       '/objects/', '/owner/', '/releases/', 'alice', 's3cret'):
            self.assertNotIn(secret, rendered)

    def verify_with_records(self):
        records = []
        with self.assertRaises(self.module.PublicCheckError) as raised:
            self.module.verify_public_latest(
                self.tag, str(self.table), str(self.staged), emit=records.append)
        return str(raised.exception), records

    def test_valid_public_latest_chains_and_digests_are_verified_without_sensitive_logs(self):
        self.trust_cert()
        records = []
        evidence = self.module.verify_public_latest(
            self.tag, str(self.table), str(self.staged), emit=records.append)
        self.assertEqual(evidence['release'], self.tag)
        self.assertEqual(evidence['base_url'], 'https://127.0.0.1')
        self.assertEqual(len(evidence['assets']), 40)
        self.assertEqual(len(records), 40)
        self.assertEqual({entry['name'] for entry in evidence['assets']}, set(self.assets))
        self.assertEqual({record['asset'] for record in records}, set(self.assets))
        for record in records:
            self.assertEqual(record['release'], self.tag)
            self.assertEqual(record['result'], 'ok')
            self.assertEqual(
                record['sha256'], hashlib.sha256(self.content(record['asset'])).hexdigest())
            self.assert_sanitized_hops(record['chain'])
        for entry in evidence['assets']:
            self.assertEqual(
                entry['sha256'], hashlib.sha256(self.content(entry['name'])).hexdigest())
            self.assert_sanitized_hops(entry['chain'])
        self.assert_no_sensitive_evidence({'evidence': evidence, 'records': records})
        self.assertEqual(len(self.requests), 120)
        for request in self.requests:
            self.assertNotIn('authorization', request['headers'])
            self.assertNotIn('cookie', request['headers'])
            self.assertNotIn('proxy-authorization', request['headers'])

    def test_verify_latest_cli_emits_json_lines_and_keeps_single_digest_modes(self):
        self.trust_cert()
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            self.module.main(['verify-latest', self.tag, str(self.table), str(self.staged)])
        lines = stream.getvalue().splitlines()
        self.assertEqual(len(lines), 40)
        for line in lines:
            record = json.loads(line)
            self.assertEqual(record['result'], 'ok')
            self.assertEqual(record['release'], self.tag)
            self.assert_sanitized_hops(record['chain'])
        self.assert_no_sensitive_evidence(lines)

    def test_cli_rejects_base_url_override(self):
        with self.assertRaises(ValueError):
            self.module.main(['verify-latest', self.tag, str(self.table), str(self.staged),
                              '--base-url', self.origin])
        self.assertEqual(
            self.original_base,
            'https://github.com/ordo-systems/keen-proxy/releases/latest/download')

    def test_missing_public_asset_fails_closed_without_retry_and_emits_failure(self):
        self.trust_cert()
        asset = self.assets[0]
        self.routes[f'/owner/repo/releases/latest/download/{asset}'] = (404, {}, b'')
        message, records = self.verify_with_records()
        self.assertIn('Post-publication public Latest check failed', message)
        self.assertIn('already public', message)
        self.assertIn('HTTP 404', message)
        self.assertEqual(len(self.requests), 1)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]['asset'], asset)
        self.assertEqual(records[0]['result'], 'failed')
        self.assertEqual(records[0]['expected_sha256'],
                         hashlib.sha256(self.content(asset)).hexdigest())
        self.assertEqual(records[0]['chain'],
                         [{'scheme': 'https', 'host': '127.0.0.1', 'status': 404}])
        self.assert_no_sensitive_evidence([message, records])

    def test_http_redirect_fails_closed_at_first_hop(self):
        self.trust_cert()
        asset = self.assets[0]
        self.routes[f'/owner/repo/releases/latest/download/{asset}'] = (
            302, {'Location': f'http://127.0.0.1:{self.port}/insecure/{asset}?token=TOPSECRET'}, b'')
        message, records = self.verify_with_records()
        self.assertIn('Public URL must use HTTPS', message)
        self.assertIn('already public', message)
        self.assertEqual(len(self.requests), 1)
        self.assertEqual(records[0]['chain'],
                         [{'scheme': 'https', 'host': '127.0.0.1', 'status': 302}])
        self.assert_no_sensitive_evidence([message, records])

    def test_redirect_with_credentials_is_rejected_without_logging_userinfo(self):
        self.trust_cert()
        asset = self.assets[0]
        self.routes[f'/owner/repo/releases/latest/download/{asset}'] = (
            302, {'Location': f'https://alice:s3cret@{self.origin.removeprefix("https://")}/x'}, b'')
        message, records = self.verify_with_records()
        self.assertIn('Public URL must not contain credentials', message)
        self.assertEqual(len(self.requests), 1)
        self.assert_no_sensitive_evidence([message, records])

    def test_wrong_public_digest_fails_closed_without_retry(self):
        self.trust_cert()
        asset = self.assets[0]
        wrong = b'wrong public bytes\n'
        self.routes[f'/objects/SECRETPATH/{asset}'] = (
            200, {'Content-Type': 'application/octet-stream'}, wrong)
        message, records = self.verify_with_records()
        self.assertIn('SHA-256 mismatch', message)
        self.assertIn('already public', message)
        self.assertEqual(sum(1 for request in self.requests
                             if request['path'] == f'/objects/SECRETPATH/{asset}'), 1)
        self.assertEqual(records[0]['sha256'], hashlib.sha256(wrong).hexdigest())
        self.assertEqual(records[0]['expected_sha256'],
                         hashlib.sha256(self.content(asset)).hexdigest())
        self.assertEqual([hop['status'] for hop in records[0]['chain']], [302, 302, 200])
        self.assert_sanitized_hops(records[0]['chain'])
        self.assert_no_sensitive_evidence([message, records])

    def test_wrong_release_identity_redirect_fails_closed(self):
        self.trust_cert()
        asset = self.assets[0]
        self.routes[f'/owner/repo/releases/latest/download/{asset}'] = (
            302, {'Location': f'/owner/repo/releases/download/v9.9.9/{asset}'}, b'')
        message, records = self.verify_with_records()
        self.assertIn('did not resolve expected release v1.2.3', message)
        self.assertEqual(len(self.requests), 1)
        self.assertEqual(records[0]['chain'],
                         [{'scheme': 'https', 'host': '127.0.0.1', 'status': 302}])

    def test_tagged_redirect_requires_canonical_origin_and_effective_port(self):
        self.trust_cert()
        asset = self.assets[0]
        path = f'/owner/repo/releases/download/{self.tag}/{asset}'
        for location, expected in (
                (f'https://evil.example{path}', 'canonical origin'),
                (f'https://localhost:{self.port}{path}', 'canonical origin'),
                (f'https://127.0.0.1:{self.port + 1}{path}', 'canonical origin')):
            with self.subTest(location=location):
                self.requests.clear()
                self.routes[f'/owner/repo/releases/latest/download/{asset}'] = (
                    302, {'Location': location}, b'')
                message, records = self.verify_with_records()
                self.assertIn(expected, message)
                self.assertEqual(len(self.requests), 1)
                self.assertEqual(records[0]['result'], 'failed')
                self.assertEqual(records[0]['chain'],
                                 [{'scheme': 'https', 'host': '127.0.0.1', 'status': 302}])
                self.assertNotIn('evil.example', message)
                self.assertNotIn('localhost', message)

    def test_malformed_redirect_url_is_rejected_without_leaking_exception_details(self):
        self.trust_cert()
        asset = self.assets[0]
        self.routes[f'/owner/repo/releases/latest/download/{asset}'] = (
            302, {'Location': 'https://[::1'}, b'')
        message, records = self.verify_with_records()
        self.assertTrue('Invalid public URL' in message or 'invalid redirect' in message, message)
        self.assertNotIn('[::1', message)
        self.assertNotIn('Traceback', message)
        self.assertEqual(len(self.requests), 1)
        self.assertEqual(records[0]['result'], 'failed')

    def test_transport_exceptions_do_not_leak_untrusted_details_or_tracebacks(self):
        self.trust_cert()
        asset = self.assets[0]
        original = self.module.urllib.request.build_opener
        self.addCleanup(setattr, self.module.urllib.request, 'build_opener', original)

        class BadStatusOpener:
            def open(self, _request, timeout=None):
                raise http.client.BadStatusLine('SECRET-STATUS-LINE\r\n')

        class BrokenResponse:
            status = 200
            headers = {}

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def getcode(self):
                return 200

            def read(self, _size=-1):
                raise http.client.IncompleteRead(b'PARTIAL-SECRET-BODY', 100)

        class InterruptedOpener:
            def __init__(self):
                self.calls = 0

            def open(self, request, timeout=None):
                self.calls += 1
                if self.calls == 1:
                    raise urllib.error.HTTPError(
                        request.full_url, 302, 'Found',
                        {'Location': f'/owner/repo/releases/download/{self_tag}/{asset}'}, None)
                return BrokenResponse()

        self_tag = self.tag
        for label, opener, expected in (
                ('bad status', BadStatusOpener(), 'public HTTPS request failed'),
                ('interrupted read', InterruptedOpener(), 'public HTTPS response read failed')):
            with self.subTest(label):
                self.module.urllib.request.build_opener = lambda *_args, _opener=opener, **_kwargs: _opener
                message, records = self.verify_with_records()
                self.assertIn(expected, message)
                self.assertNotIn('SECRET-STATUS-LINE', message)
                self.assertNotIn('PARTIAL-SECRET-BODY', message)
                self.assertNotIn('Traceback', message)
                self.assertEqual(records[0]['result'], 'failed')
                self.assertNotIn('SECRET', json.dumps(records))
                self.assert_sanitized_hops(records[0]['chain'])

    def test_oversized_public_response_is_rejected_without_unbounded_read(self):
        self.trust_cert()
        asset = self.assets[0]
        oversized = self.content(asset) + b'extra bytes\n'
        self.routes[f'/objects/SECRETPATH/{asset}'] = (
            200, {'Content-Type': 'application/octet-stream'}, oversized)
        message, records = self.verify_with_records()
        self.assertIn('exceeds trusted staged size', message)
        self.assertEqual(sum(1 for request in self.requests
                             if request['path'] == f'/objects/SECRETPATH/{asset}'), 1)
        self.assertEqual(records[0]['result'], 'failed')
        self.assertEqual([hop['status'] for hop in records[0]['chain']], [302, 302, 200])
        self.assert_no_sensitive_evidence([message, records])

        # Also reject oversized chunked body without Content-Length by streaming bound.
        original = self.module.urllib.request.build_opener
        self.addCleanup(setattr, self.module.urllib.request, 'build_opener', original)
        self_tag = self.tag

        class OversizeStreamResponse:
            status = 200
            headers = {}

            def __init__(self, data):
                self.data = data
                self.offset = 0

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def getcode(self):
                return 200

            def read(self, size=-1):
                if self.offset >= len(self.data):
                    return b''
                end = len(self.data) if size < 0 else min(len(self.data), self.offset + size)
                chunk = self.data[self.offset:end]
                self.offset = end
                return chunk

        class RedirectThenOversizeOpener:
            def __init__(self):
                self.calls = 0

            def open(self, request, timeout=None):
                self.calls += 1
                if self.calls == 1:
                    raise urllib.error.HTTPError(
                        request.full_url, 302, 'Found',
                        {'Location': f'/owner/repo/releases/download/{self_tag}/{asset}'}, None)
                return OversizeStreamResponse(oversized)

        self.module.urllib.request.build_opener = lambda *_args, **_kwargs: RedirectThenOversizeOpener()
        message, records = self.verify_with_records()
        self.assertIn('exceeds trusted staged size', message)
        self.assertNotIn('extra bytes', message)
        self.assertEqual(records[0]['result'], 'failed')
        self.assert_no_sensitive_evidence([message, records])

    def test_missing_or_mismatched_trusted_staged_bytes_fail_before_network(self):
        self.trust_cert()
        asset = self.assets[0]
        path = self.staged / asset
        original = path.read_bytes()
        path.unlink()
        message, records = self.verify_with_records()
        self.assertIn('Trusted staged asset is missing or not regular', message)
        self.assertEqual(self.requests, [])
        self.assertEqual(records, [])
        path.write_bytes(original + b'changed\n')
        message, records = self.verify_with_records()
        self.assertIn('Trusted staged asset differs from SHA256SUMS', message)
        self.assertEqual(self.requests, [])
        self.assertEqual(records, [])

    def test_untrusted_tls_certificate_is_rejected(self):
        previous = os.environ.pop('SSL_CERT_FILE', None)
        try:
            message, records = self.verify_with_records()
        finally:
            if previous is not None:
                os.environ['SSL_CERT_FILE'] = previous
        self.assertIn('TLS certificate verification failed', message)
        self.assertIn('already public', message)
        self.assertEqual(records[0]['result'], 'failed')
        self.assert_sanitized_hops(records[0]['chain'])

    def test_last_asset_failure_preserves_flushed_prior_successes_and_sanitized_chain(self):
        self.trust_cert()
        last_asset = self.assets[-1]
        self.routes.pop(f'/objects/SECRETPATH/{last_asset}')

        class FlushTrackingStream(io.StringIO):
            def __init__(self):
                super().__init__()
                self.flushes = 0

            def flush(self):
                self.flushes += 1
                super().flush()

        stream = FlushTrackingStream()
        with self.assertRaises(self.module.PublicCheckError) as raised:
            with contextlib.redirect_stdout(stream):
                self.module.verify_public_latest(self.tag, str(self.table), str(self.staged))
        lines = stream.getvalue().splitlines()
        self.assertEqual(len(lines), 40)
        self.assertGreaterEqual(stream.flushes, 40)
        records = [json.loads(line) for line in lines]
        self.assertEqual([record['result'] for record in records[:-1]], ['ok'] * 39)
        self.assertEqual({record['asset'] for record in records[:-1]},
                         set(self.assets[:-1]))
        failed = records[-1]
        self.assertEqual(failed['asset'], last_asset)
        self.assertEqual(failed['result'], 'failed')
        self.assertEqual(failed['chain'], [
            {'scheme': 'https', 'host': '127.0.0.1', 'status': 302},
            {'scheme': 'https', 'host': '127.0.0.1', 'status': 302},
            {'scheme': 'https', 'host': '127.0.0.1', 'status': 404},
        ])
        self.assertIn('already public', str(raised.exception))
        self.assert_no_sensitive_evidence(records)
        self.assertEqual(len(self.requests), 120)
        self.assertEqual(len({request['path'] for request in self.requests}), 120)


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
                    pin = root / 'internal/domain/catalog/presets.version'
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
                        expected_notices.add('internal/domain/catalog/presets.version')
                        self.assertEqual(notices.extractfile('internal/domain/catalog/presets.version').read(), b'v0.2.1\n')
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
pin = Path('internal/domain/catalog/presets.version').read_text().strip()
if pin != os.environ['TEST_CATALOG_LATEST']:
    sys.exit('stale tagged catalog')
''')
        catalog = self.root / 'release-source/internal/domain/catalog'
        catalog.mkdir(parents=True)
        (catalog / 'presets.version').write_text('v0.5.0\n')
        (self.root / 'packaging-ci').mkdir()
        shutil.copyfile(PACKAGE_ASSETS, self.root / 'packaging-ci/package-assets.py')
        shutil.copyfile(PACKAGE_KEY_TOOL, self.root / 'packaging-ci/package-keys.py')
        wrapper = self.root / 'packaging-ci/package-integrity.py'
        wrapper.write_text(textwrap.dedent('''\
import os
import sys
real = %r
args = sys.argv[1:]
if args and args[0] == 'verify-latest':
    log = os.environ.get('TEST_VERIFY_LATEST_LOG')
    if log:
        with open(log, 'a', encoding='utf-8') as stream:
            stream.write(' '.join(args) + '\\n')
    if os.environ.get('TEST_VERIFY_LATEST_FAIL') == '1':
        print('simulated post-publication public check failure', file=sys.stderr)
        sys.exit(1)
    sys.exit(0)
os.execv(sys.executable, [sys.executable, '-I', real] + args)
''') % str(PACKAGE_INTEGRITY))
        (self.root / 'packaging').mkdir()
        (self.root / 'packaging/architectures.txt').write_text(PACKAGE_TABLE)

    def publish(self, *, recovery=False, failed_upload='', tag_moved=False,
                tag_moved_on_verify=False, historical=False, native=True, latest='v1.2.2',
                highest=None, latest_assets=('install.sh',), latest_error='',
                catalog_latest='v0.5.0', tag_moved_on_catalog=False, preflight=False,
                packages=False, restore_keys=False, release_list=None,
                package_source=False, package_digest='auto', fail_public_check=False):
        if package_digest == 'auto':
            package_digest = getattr(self, 'default_package_digest', '')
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
            printf '%s\n' "$8" >> "$TEST_ROOT/patch-log"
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
                    '--restore-package-assets' if restore_keys else '',
                    TEST_VERIFY_LATEST_LOG=str(self.root / 'verify-latest.log'),
                    TEST_VERIFY_LATEST_FAIL='1' if fail_public_check else '0')
        if package_source is None:
            env.pop('RELEASE_PACKAGE_SOURCE', None)
        else:
            env['RELEASE_PACKAGE_SOURCE'] = str(package_source).lower()
        if package_digest is None:
            env.pop('RELEASE_PACKAGE_DIGEST', None)
        else:
            env['RELEASE_PACKAGE_DIGEST'] = package_digest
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

    def write_tagged_installer(self, *, pub=None, pem=None):
        pub = (hashlib.sha256(b'tagged release asset: keenproxy.pub\n').hexdigest()
               if pub is None else pub)
        pem = (hashlib.sha256(b'tagged release asset: keenproxy.pem\n').hexdigest()
               if pem is None else pem)
        installer = (f'# Disposable fixture pins.\n'
                     f'trusted_pub_sha256={pub}\ntrusted_pem_sha256={pem}\n')
        tagged = self.root / 'release-source/tools/package-install.sh'
        tagged.parent.mkdir(parents=True, exist_ok=True)
        tagged.write_text(installer)
        if (self.local / 'package-install.sh').exists():
            (self.local / 'package-install.sh').write_text(installer)
            self.rewrite_asset('package-install.sh')

    def rewrite_asset(self, name, data=None):
        if data is not None:
            (self.local / name).write_bytes(data)
        checksums = self.local / 'SHA256SUMS'
        digest = hashlib.sha256((self.local / name).read_bytes()).hexdigest()
        lines = checksums.read_text().splitlines()
        found = False
        rewritten = []
        for line in lines:
            if line.split()[1] == name:
                rewritten.append(f'{digest}  {name}')
                found = True
            else:
                rewritten.append(line)
        self.assertTrue(found)
        checksums.write_text('\n'.join(rewritten) + '\n')

    def mark_bootstrap(self, value):
        content = f'#!/bin/sh\npackage_default={value}\n'
        (self.local / 'bootstrap.sh').write_text(content)
        self.rewrite_asset('bootstrap.sh')
        tagged = self.root / 'release-source/tools/bootstrap.sh'
        tagged.parent.mkdir(parents=True, exist_ok=True)
        tagged.write_text(content)

    def clear_bootstrap_marker(self):
        (self.local / 'bootstrap.sh').write_text('#!/bin/sh\n')
        self.rewrite_asset('bootstrap.sh')
        tagged = self.root / 'release-source/tools/bootstrap.sh'
        if tagged.exists():
            tagged.unlink()

    def add_package_assets(self):
        output = self.root / 'keenproxy-packages'
        for directory, names in (('feed', PACKAGE_FEED), ('keys', PACKAGE_KEYS)):
            (output / directory).mkdir(parents=True)
            for name in names:
                (output / directory / name).write_text(f'tagged release asset: {name}\n')
        tagged = self.root / 'release-source/tools/package-install.sh'
        self.write_tagged_installer()
        (self.local / 'package-install.sh').write_text(tagged.read_text())
        step = release_step('Add signed packages, public keys, and installer to release checksums')
        result = subprocess.run(['bash', '-euc', step], env=dict(
            os.environ, RELEASE_TAG='v1.2.3', RUNNER_TEMP=str(self.root)), cwd=self.root,
            capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.names.update(PACKAGE_FEED | PACKAGE_KEYS | {'package-install.sh'})
        digest = subprocess.run([
            sys.executable, '-I', PACKAGE_INTEGRITY, 'digest', 'v1.2.3',
            str(self.root / 'packaging/architectures.txt'), str(self.local), '--staged'],
            capture_output=True, text=True, timeout=10)
        self.assertEqual(digest.returncode, 0, digest.stderr)
        self.default_package_digest = digest.stdout.strip()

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

    def test_skipped_package_job_blocks_new_package_release_but_keeps_older_draft(self):
        (self.local / 'package-install.sh').write_text('candidate installer\n')
        for marker in (0, 1):
            self.mark_bootstrap(marker)
            with self.subTest(marker=marker):
                result = self.publish(package_source=True, preflight=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('requires the complete signed package payload', result.stderr)
                self.assertFalse((self.root / 'gh-called').exists())
                self.assertEqual(list(self.remote.iterdir()), [])
                self.assertFalse((self.root / 'published').exists())

        self.clear_bootstrap_marker()
        # Drafts whose tagged source predates package support keep the old unsigned rules.
        result = self.publish(package_source=False, preflight=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.root / 'gh-called').exists())

    def test_new_package_release_rejects_missing_blank_or_false_source_flag_when_marked(self):
        self.add_package_assets()
        cases = (('missing', None), ('blank', ''), ('false', False))
        for marker in (0, 1):
            self.mark_bootstrap(marker)
            for label, value in cases:
                with self.subTest(marker=marker, flag=label):
                    result = self.publish(package_source=value, packages=True, preflight=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('missing or false package-source flag', result.stderr)
                    self.assertFalse((self.root / 'gh-called').exists())
                    self.assertEqual(list(self.remote.iterdir()), [])

    def test_new_package_release_rejects_true_source_without_matching_bootstrap_marker(self):
        self.add_package_assets()
        result = self.publish(package_source=True, packages=True, preflight=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('missing a bootstrap package_default capability marker', result.stderr)
        self.assertFalse((self.root / 'gh-called').exists())

        self.mark_bootstrap(0)
        (self.local / 'bootstrap.sh').write_text('#!/bin/sh\n')
        self.rewrite_asset('bootstrap.sh')
        result = self.publish(package_source=True, packages=True, preflight=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('inconsistent bootstrap package capability markers', result.stderr)
        self.assertFalse((self.root / 'gh-called').exists())

        self.mark_bootstrap(0)
        tagged = self.root / 'release-source/tools/bootstrap.sh'
        tagged.write_text('#!/bin/sh\npackage_default=1\n')
        result = self.publish(package_source=True, packages=True, preflight=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('inconsistent bootstrap package capability markers', result.stderr)
        self.assertFalse((self.root / 'gh-called').exists())

    def test_new_package_release_rejects_incomplete_package_payload(self):
        self.add_package_assets()
        self.mark_bootstrap(0)
        (self.local / 'Packages.rsa').unlink()
        result = self.publish(package_source=True, packages=True, preflight=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Packages.rsa', result.stdout + result.stderr)
        self.assertFalse((self.root / 'gh-called').exists())

    def test_new_package_release_rejects_public_key_mismatch_before_attestation(self):
        self.add_package_assets()
        self.mark_bootstrap(0)
        self.rewrite_asset('keenproxy.pub', b'different public key bytes\n')
        result = self.publish(package_source=True, packages=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('does not match tagged trusted_pub_sha256', result.stderr)
        self.assertFalse((self.root / 'gh-called').exists())
        self.assertEqual(list(self.remote.iterdir()), [])
        self.assertFalse((self.root / 'published').exists())

    def test_new_package_release_rejects_pinned_pem_mismatch(self):
        self.add_package_assets()
        self.mark_bootstrap(0)
        self.rewrite_asset('keenproxy.pem', b'different public pem bytes\n')
        result = self.publish(package_source=True, packages=True, preflight=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('does not match tagged trusted_pem_sha256', result.stderr)
        self.assertFalse((self.root / 'gh-called').exists())

    def test_new_package_release_rejects_empty_public_key(self):
        self.add_package_assets()
        self.mark_bootstrap(0)
        self.rewrite_asset('keenproxy.pub', b'')
        result = self.publish(package_source=True, packages=True, preflight=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('pub public key is empty', result.stderr)
        self.assertFalse((self.root / 'gh-called').exists())

    def test_new_package_release_rejects_missing_public_key(self):
        self.add_package_assets()
        self.mark_bootstrap(0)
        (self.local / 'keenproxy.pem').unlink()
        result = self.publish(package_source=True, packages=True, preflight=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('keenproxy.pem', result.stdout + result.stderr)
        self.assertFalse((self.root / 'gh-called').exists())

    def test_new_package_release_blocks_unconfirmed_pem_pin(self):
        self.add_package_assets()
        self.mark_bootstrap(0)
        self.write_tagged_installer(pem='UNCONFIRMED')
        result = self.publish(package_source=True, packages=True, preflight=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('trusted_pem_sha256 is UNCONFIRMED', result.stderr)
        self.assertFalse((self.root / 'gh-called').exists())

    def test_new_package_release_rejects_changed_or_missing_tagged_installer(self):
        self.add_package_assets()
        self.mark_bootstrap(0)
        tagged = self.root / 'release-source/tools/package-install.sh'
        original_tagged = tagged.read_text()
        tagged.write_text('changed installer bytes\n')
        result = self.publish(package_source=True, packages=True, preflight=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('retained package-install.sh differs from the tagged source', result.stderr)
        self.assertFalse((self.root / 'gh-called').exists())

        tagged.write_text(original_tagged)
        tagged.unlink()
        result = self.publish(package_source=True, packages=True, preflight=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('tagged tools/package-install.sh is missing', result.stderr)
        self.assertFalse((self.root / 'gh-called').exists())

    def assert_new_package_release_publishes(self, marker):
        self.add_package_assets()
        self.mark_bootstrap(marker)
        preflight = self.publish(package_source=True, packages=True, preflight=True)
        self.assertEqual(preflight.returncode, 0, preflight.stderr)
        self.assertFalse((self.root / 'gh-called').exists())
        result = self.publish(package_source=True, packages=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(set((self.root / 'published').read_text().splitlines()), self.names)
        self.assertEqual((self.root / 'make-latest').read_text().strip(), 'make_latest=true')

    def test_new_package_release_publishes_complete_synthetic_pinned_payload(self):
        self.assert_new_package_release_publishes(0)

    def test_new_package_release_publishes_with_stage_two_bootstrap_marker(self):
        self.assert_new_package_release_publishes(1)

    def test_published_repair_keeps_existing_package_rules(self):
        self.add_package_assets()
        self.mark_bootstrap(1)
        self.write_tagged_installer(pem='UNCONFIRMED')
        for name in self.names:
            shutil.copyfile(self.local / name, self.remote / name)
        result = self.publish(recovery=True, packages=True, package_source=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual({path.name for path in self.remote.iterdir()}, self.names)
        self.assertFalse((self.root / 'published').exists())
        self.assertFalse((self.root / 'gh-called').exists())
        self.assertFalse((self.root / 'verify-latest.log').exists())

    def test_new_package_release_rejects_retained_bootstrap_changed_with_same_marker(self):
        self.add_package_assets()
        for marker in (0, 1):
            with self.subTest(marker=marker):
                self.mark_bootstrap(marker)
                (self.local / 'bootstrap.sh').write_text(
                    f'#!/bin/sh\npackage_default={marker}\n# changed bootstrap bytes\n')
                self.rewrite_asset('bootstrap.sh')
                result = self.publish(package_source=True, packages=True, preflight=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('retained bootstrap.sh differs from the tagged source', result.stderr)
                self.assertFalse((self.root / 'gh-called').exists())
                self.assertEqual(list(self.remote.iterdir()), [])

    def test_new_package_release_requires_matching_verified_package_digest(self):
        self.add_package_assets()
        self.mark_bootstrap(1)
        for label, digest, message in (
                ('missing', None, 'requires a verified package artifact digest'),
                ('blank', '', 'requires a verified package artifact digest'),
                ('mismatched', '0' * 64, 'does not match the verified signing digest')):
            with self.subTest(label):
                result = self.publish(package_source=True, packages=True, preflight=True,
                                      package_digest=digest)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertFalse((self.root / 'gh-called').exists())
                self.assertEqual(list(self.remote.iterdir()), [])
                self.assertFalse((self.root / 'published').exists())
        self.rewrite_asset('Packages.gz', b'changed package bytes\n')
        result = self.publish(package_source=True, packages=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('does not match the verified signing digest', result.stderr)
        self.assertEqual(list(self.remote.iterdir()), [])
        self.assertFalse((self.root / 'published').exists())

    def test_new_package_latest_runs_public_check_after_single_patch(self):
        self.add_package_assets()
        self.mark_bootstrap(1)
        result = self.publish(package_source=True, packages=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / 'patch-log').read_text().splitlines(), ['make_latest=true'])
        calls = (self.root / 'verify-latest.log').read_text().splitlines()
        self.assertEqual(len(calls), 1)
        args = calls[0].split()
        self.assertEqual(len(args), 4)
        self.assertEqual(args[0], 'verify-latest')
        self.assertEqual(args[1], 'v1.2.3')
        self.assertEqual(args[2], str(self.root / 'packaging/architectures.txt'))
        self.assertEqual(args[3], str(self.local))

    def test_post_publication_check_failure_is_explicit_already_public_and_not_retried(self):
        self.add_package_assets()
        self.mark_bootstrap(1)
        result = self.publish(package_source=True, packages=True, fail_public_check=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('post-publication public Latest check failed after publication', result.stderr)
        self.assertIn('already public', result.stderr)
        self.assertEqual((self.root / 'patch-log').read_text().splitlines(), ['make_latest=true'])
        self.assertEqual(len((self.root / 'verify-latest.log').read_text().splitlines()), 1)
        self.assertEqual(set((self.root / 'published').read_text().splitlines()), self.names)
        self.assertEqual((self.root / 'make-latest').read_text().strip(), 'make_latest=true')

    def test_new_package_non_latest_patch_skips_public_check(self):
        self.add_package_assets()
        self.mark_bootstrap(1)
        result = self.publish(package_source=True, packages=True, highest='v1.10.0',
                              latest_assets=('install.sh',))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / 'make-latest').read_text().strip(), 'make_latest=false')
        self.assertFalse((self.root / 'verify-latest.log').exists())
        self.assertTrue((self.root / 'published').exists())

    def test_historical_unsigned_latest_skips_package_public_check_and_keeps_single_patch(self):
        result = self.publish(latest='')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / 'make-latest').read_text().strip(), 'make_latest=true')
        self.assertEqual((self.root / 'patch-log').read_text().splitlines(), ['make_latest=true'])
        self.assertFalse((self.root / 'verify-latest.log').exists())
        self.assertEqual(set((self.root / 'published').read_text().splitlines()), self.names)

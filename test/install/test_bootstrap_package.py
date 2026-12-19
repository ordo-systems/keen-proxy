"""Exercise package-default bootstrap dispatch, raw opt-out marker, and ownership."""
import fcntl
import hashlib
import os
from pathlib import Path
import re
import shutil
import unittest

from test_bootstrap import BootstrapFixture, ROOT


class PackageBootstrapFixture(BootstrapFixture):
    def setUp(self):
        super().setUp()
        self.executable(self.prefix / 'bin/opkg', 'exit 0')

    def installer_calls(self):
        path = self.prefix / 'installer-calls'
        if not path.exists():
            return []
        return path.read_text().splitlines()

    def requests_list(self):
        if not self.requests.exists():
            return []
        return self.requests.read_text().splitlines()

    def rewrite_manifest(self, folder, mutate):
        sums = folder / 'SHA256SUMS'
        lines = mutate(sums.read_text().splitlines())
        sums.write_text('\n'.join(lines) + ('\n' if lines else ''))

    def assert_no_marker(self):
        marker = self.prefix / 'share/keenproxy/raw-only'
        self.assertFalse(marker.exists() or marker.is_symlink(), marker)

    def assert_marker(self):
        marker = self.prefix / 'share/keenproxy/raw-only'
        self.assertTrue(marker.is_file() and not marker.is_symlink())
        self.assertEqual(marker.read_bytes(), b'1\n')
        return marker

    def raw_state(self, package_default=0, tag='v1.2.3', lite=False):
        if not (self.mirror / tag).exists():
            self.release(tag, lite=lite)
        self.bootstrap_script = self.private_bootstrap(
            package_default, name=f'raw-{package_default}.sh')
        args = ['--version', tag] + (['--lite'] if lite else [])
        result = self.bootstrap(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_no_marker()
        if self.requests.exists():
            self.requests.unlink()

    def package_script(self, package_default=1, installer_sha=None, name=None):
        if installer_sha is None:
            installer_sha = self.package_installer()
        self.bootstrap_script = self.private_bootstrap(
            package_default, installer_sha, name=name or f'package-{package_default}.sh')

    def mark_start_check(self, asset):
        text = asset.read_text()
        check = (
            'if [ "$1" = --fixture-start ]; then\n'
            '    [ -f "$KEENPROXY_PREFIX/share/keenproxy/raw-only" ] &&\n'
            '    [ "$(cat "$KEENPROXY_PREFIX/share/keenproxy/raw-only")" = 1 ] || exit 61\n'
            '    exit 0\n'
            'fi'
        )
        self.assertIn('if [ "$1" = --fixture-start ]; then exit 0; fi', text)
        asset.write_text(text.replace(
            'if [ "$1" = --fixture-start ]; then exit 0; fi', check))
        self.write_checksums(asset.parent)

    def add_poisoned_release_script(self, folder):
        path = folder / 'package-install.sh'
        path.write_text('#!/bin/sh\ntouch "$KEENPROXY_PREFIX/poisoned-release-script"\nexit 0\n')
        self.write_checksums(folder)
        return path

    def managed_state(self, owner='keenproxy\n', variant='full',
                      current='v1.2.3', target='v1.2.4'):
        owner = owner.strip()
        self.assertIn(owner, ('keenproxy', 'keenproxy-lite'))
        if self.env.get('KEENPROXY_PLATFORM') == 'openwrt':
            binary = self.prefix / 'usr/bin/keenproxy'
            service = self.prefix / 'etc/init.d/keenproxy'
            share = self.prefix / 'usr/share/keenproxy'
            service_marker = '# KeenProxy OpenWrt service'
        else:
            binary = self.prefix / 'bin/keenproxy'
            service = self.prefix / 'etc/init.d/S99keenproxy'
            share = self.prefix / 'share/keenproxy'
            service_marker = '# KeenProxy Entware service'
        binary.parent.mkdir(parents=True, exist_ok=True)
        self.executable(binary, 'echo old-managed-install')
        service.parent.mkdir(parents=True, exist_ok=True)
        self.executable(service, service_marker + '\nexit 0')
        share.mkdir(parents=True, exist_ok=True)
        (share / 'release').write_text(
            f'current {current}\nprevious \nvariant {variant}\n')
        (share / 'package-owner').write_text(owner + '\n')
        if not (self.mirror / target).exists():
            self.release(target, lite=(variant == 'lite'))
        self.add_package_assets(target)
        return binary, service, share


class PackageDefaultTest(PackageBootstrapFixture):
    def test_help_exposes_raw_and_legacy_inputs(self):
        result = self.bootstrap('--help')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('--raw', result.stdout)
        self.assertIn('--version', result.stdout)
        self.assertIn('--lite', result.stdout)
        self.assertIn('--uninstall', result.stdout)

    def test_single_rollout_and_installer_pin_literals(self):
        script = (ROOT / 'tools/bootstrap.sh').read_text()
        self.assertEqual(len(re.findall(r'(?m)^package_default=[01]$', script)), 1)
        self.assertEqual(len(re.findall(r'(?m)^package_installer_sha256=\S+$', script)), 1)

    def test_stage0_fresh_default_remains_raw_without_marker(self):
        release = self.release('v1.2.3')
        self.package_script(0)
        result = self.bootstrap()
        self.assert_panel_access(result)
        self.assertEqual(self.binary.read_bytes(), release.read_bytes())
        self.assert_no_marker()
        self.assertFalse((self.prefix / 'installer-calls').exists())
        self.assertNotIn('/main/tools/package-install.sh', self.requests.read_text())

    def test_stage1_fresh_default_hands_off_to_pinned_package_installer(self):
        self.release('v1.2.3')
        self.add_package_assets('v1.2.3')
        self.package_script(1)
        result = self.bootstrap()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.installer_calls(), ['fixture-installer --version v1.2.3'])
        self.assert_no_marker()
        requests = self.requests.read_text()
        self.assertIn('/main/tools/package-install.sh', requests)
        self.assertIn('/releases/download/v1.2.3/SHA256SUMS', requests)
        self.assertNotIn('/v1.2.3/keenproxy.pem', requests)
        self.assertNotIn('/v1.2.3/Packages.gz', requests)
        self.assertNotIn('/v1.2.3/Packages.rsa', requests)
        self.assertFalse(self.binary.exists())

    def test_stage1_fresh_default_lite_passes_exact_tag_and_lite(self):
        self.release('v1.2.3', lite=True)
        self.add_package_assets('v1.2.3')
        self.package_script(1)
        result = self.bootstrap('--version', '1.2.3', '--lite')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.installer_calls(),
                         ['fixture-installer --version v1.2.3 --lite'])

    def test_stage1_existing_raw_without_marker_migrates_and_validates_variant(self):
        for lite, extra_args, expected_extra in (
                (False, [], ''),
                (True, [], ''),
                (True, ['--lite'], ' --lite')):
            with self.subTest(lite=lite, extra=extra_args):
                self.setUp()
                if lite:
                    self.release('v1.2.3', lite=True)
                self.raw_state(tag='v1.2.3', lite=lite)
                self.release('v1.2.4', lite=lite)
                self.add_package_assets('v1.2.4')
                self.package_script(1)
                variant = 'lite' if lite else 'full'
                result = self.bootstrap('--version', 'v1.2.4', *extra_args)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.installer_calls(), [
                    'fixture-installer --migrate --version v1.2.4 '
                    f'--expect-current v1.2.3 --expect-variant {variant}{expected_extra}'
                ])
                self.assert_no_marker()
                requests = self.requests.read_text()
                self.assertNotIn('/releases/download/v1.2.4/keenproxy-linux-', requests)
                self.assertNotIn('/releases/download/v1.2.4/keenproxy-lite-linux-', requests)
                self.assertEqual(release_bytes := self.release_record_bytes(),
                                 b'current v1.2.3\nprevious \nvariant '
                                 + variant.encode() + b'\n')

    def test_stage2_implicit_migration_rejects_full_to_lite_switch_before_network(self):
        self.raw_state(tag='v1.2.3', lite=False)
        old = self.binary.read_bytes()
        record = self.release_record_bytes()
        self.release('v1.2.4', lite=True)
        self.add_package_assets('v1.2.4')
        self.package_script(1)
        result = self.bootstrap('--version', 'v1.2.4', '--lite')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('cannot switch package variants during migration', result.stderr)
        self.assertFalse(self.requests.exists())
        self.assertFalse((self.prefix / 'installer-calls').exists())
        self.assertEqual(self.binary.read_bytes(), old)
        self.assertEqual(self.release_record_bytes(), record)
        self.assert_no_marker()

    def test_stage2_explicit_raw_lite_switches_raw_full_and_persists_marker(self):
        first = self.release('v1.2.3')
        self.package_script(0)
        result = self.bootstrap('--version', 'v1.2.3')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_no_marker()
        self.assertEqual(self.binary.read_bytes(), first.read_bytes())
        if self.requests.exists():
            self.requests.unlink()
        candidate = self.release('v1.2.4', lite=True)
        self.package_script(1)
        result = self.bootstrap('--raw', '--version', 'v1.2.4', '--lite')
        self.assert_panel_access(result)
        self.assertEqual(self.binary.read_bytes(), candidate.read_bytes())
        self.assert_marker()
        self.assertEqual(self.release_record_bytes(),
                         b'current v1.2.4\nprevious v1.2.3\nvariant lite\nprevious_variant full\n')
        self.assertFalse((self.prefix / 'installer-calls').exists())
        requests = self.requests.read_text()
        self.assertIn('/v1.2.4/keenproxy-lite-linux-arm64', requests)
        self.assertNotIn('/main/tools/package-install.sh', requests)

    def test_v111_legacy_worker_full_target_from_current_lite_restores_full_binary_and_history(self):
        for package_default in (0, 1):
            with self.subTest(package_default=package_default):
                self.setUp()
                full = self.release('v1.2.3')
                lite = self.release('v1.2.4', lite=True)
                self.package_script(0)
                self.assertEqual(self.bootstrap('--version', 'v1.2.3').returncode, 0)
                self.assert_no_marker()
                result = self.bootstrap('--version', 'v1.2.4', '--lite')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.binary.read_bytes(), lite.read_bytes())
                self.assertEqual(self.release_record_bytes(),
                                 b'current v1.2.4\nprevious v1.2.3\nvariant lite\nprevious_variant full\n')
                if self.requests.exists():
                    self.requests.unlink()
                self.package_script(package_default)
                result = self.bootstrap(
                    '--version', 'v1.2.3', '--expect-current', 'v1.2.4',
                    '--expect-variant', 'lite', '--no-pkg-install')
                self.assert_panel_access(result)
                self.assertEqual(self.binary.read_bytes(), full.read_bytes())
                self.assertEqual(self.release_record_bytes(),
                                 b'current v1.2.3\nprevious v1.2.4\nvariant full\nprevious_variant lite\n')
                self.assert_no_marker()
                self.assertFalse((self.prefix / 'installer-calls').exists())
                requests = self.requests.read_text()
                self.assertIn('/v1.2.3/keenproxy-linux-arm64', requests)
                self.assertNotIn('/main/tools/package-install.sh', requests)

    def release_record_bytes(self):
        return (self.prefix / 'share/keenproxy/release').read_bytes()

    def test_stage1_existing_raw_marker_stays_raw(self):
        self.release('v1.2.3')
        self.package_script(0)
        result = self.bootstrap('--raw', '--version', 'v1.2.3')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_marker()
        self.release('v1.2.4')
        self.add_package_assets('v1.2.4')
        self.package_script(1)
        result = self.bootstrap('--version', 'v1.2.4')
        self.assert_panel_access(result)
        self.assert_marker()
        self.assertFalse((self.prefix / 'installer-calls').exists())
        self.assertIn('current v1.2.4', (self.prefix / 'share/keenproxy/release').read_text())
        self.assertNotIn('/main/tools/package-install.sh', self.requests.read_text())

    def test_stage0_existing_raw_stays_raw_without_marker_change(self):
        self.raw_state()
        self.release('v1.2.4')
        self.add_package_assets('v1.2.4')
        self.package_script(0)
        result = self.bootstrap('--version', 'v1.2.4')
        self.assert_panel_access(result)
        self.assert_no_marker()
        self.assertFalse((self.prefix / 'installer-calls').exists())
        self.assertIn('current v1.2.4', (self.prefix / 'share/keenproxy/release').read_text())

    def test_internal_legacy_worker_stays_raw_and_never_changes_preference(self):
        for package_default in (0, 1):
            for lite in (False, True):
                with self.subTest(package_default=package_default, lite=lite):
                    self.setUp()
                    if lite:
                        self.release('v1.2.3', lite=True)
                    self.raw_state(tag='v1.2.3', lite=lite)
                    self.release('v1.2.4', lite=lite)
                    self.add_package_assets('v1.2.4')
                    self.package_script(package_default)
                    args = ['--version', 'v1.2.4', '--expect-current', 'v1.2.3',
                            '--expect-variant', 'lite' if lite else 'full', '--no-pkg-install']
                    if lite:
                        args.append('--lite')
                    result = self.bootstrap(*args)
                    self.assert_panel_access(result)
                    self.assert_no_marker()
                    self.assertFalse((self.prefix / 'installer-calls').exists())
                    self.assertEqual(
                        (self.prefix / 'share/keenproxy/release').read_text(),
                        f'current v1.2.4\nprevious v1.2.3\nvariant '
                        f'{"lite" if lite else "full"}\n')

    def test_internal_legacy_worker_preserves_existing_marker_on_success_and_failure(self):
        for package_default in (0, 1):
            for outcome in ('success', 'failure'):
                with self.subTest(package_default=package_default, outcome=outcome):
                    self.setUp()
                    self.release('v1.2.3')
                    self.package_script(0)
                    self.assertEqual(self.bootstrap('--raw', '--version', 'v1.2.3').returncode, 0)
                    marker = self.assert_marker()
                    old = self.binary.read_bytes()
                    candidate = self.release('v1.2.4', start=(outcome == 'success'))
                    self.add_package_assets('v1.2.4')
                    self.package_script(package_default)
                    result = self.bootstrap(
                        '--version', 'v1.2.4', '--expect-current', 'v1.2.3',
                        '--expect-variant', 'full', '--no-pkg-install')
                    self.assertEqual(marker.read_bytes(), b'1\n')
                    record = (self.prefix / 'share/keenproxy/release').read_text()
                    self.assertFalse((self.prefix / 'installer-calls').exists())
                    self.assertNotIn('/main/tools/package-install.sh',
                                     self.requests.read_text())
                    if outcome == 'success':
                        self.assert_panel_access(result)
                        self.assertEqual(self.binary.read_bytes(), candidate.read_bytes())
                        self.assertIn('current v1.2.4', record)
                        self.assertNotEqual(self.binary.read_bytes(), old)
                    else:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertEqual(self.binary.read_bytes(), old)
                        self.assertIn('current v1.2.3', record)
                        self.assertTrue((self.prefix / 'running').exists())

    def test_internal_legacy_worker_failure_without_marker_does_not_record_opt_out(self):
        for package_default in (0, 1):
            for lite in (False, True):
                with self.subTest(package_default=package_default, lite=lite):
                    self.setUp()
                    if lite:
                        self.release('v1.2.3', lite=True)
                    self.raw_state(lite=lite)
                    self.assert_no_marker()
                    old = self.binary.read_bytes()
                    candidate = self.release('v1.2.4', start=False, lite=lite)
                    script = candidate.read_text().replace(
                        'if [ "$1" = --fixture-start ]; then exit 1; fi',
                        'if [ "$1" = --fixture-start ]; then\n'
                        '    touch "$KEENPROXY_PREFIX/candidate-start-attempted"\n'
                        '    exit 1\n'
                        'fi')
                    self.assertIn('candidate-start-attempted', script)
                    candidate.write_text(script)
                    self.write_checksums(candidate.parent)
                    self.add_package_assets('v1.2.4')
                    self.package_script(package_default)
                    variant = 'lite' if lite else 'full'
                    args = ['--version', 'v1.2.4', '--expect-current', 'v1.2.3',
                            '--expect-variant', variant, '--no-pkg-install']
                    if lite:
                        args.append('--lite')
                    result = self.bootstrap(*args)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertTrue((self.prefix / 'candidate-start-attempted').exists())
                    self.assert_no_marker()
                    self.assertEqual(self.binary.read_bytes(), old)
                    record = (self.prefix / 'share/keenproxy/release').read_text()
                    self.assertIn('current v1.2.3', record)
                    self.assertIn(f'variant {variant}', record)
                    self.assertTrue((self.prefix / 'running').exists())
                    self.assertFalse((self.prefix / 'installer-calls').exists())
                    self.assertNotIn('/main/tools/package-install.sh',
                                     self.requests.read_text())

    def test_explicit_raw_persists_opt_out_before_start_for_both_variants_and_states(self):
        for package_default in (0, 1):
            for lite in (False, True):
                with self.subTest(package_default=package_default, lite=lite):
                    self.setUp()
                    asset = self.release('v1.2.3', lite=lite)
                    self.mark_start_check(asset)
                    self.package_script(package_default)
                    args = ['--raw'] + (['--lite'] if lite else [])
                    result = self.bootstrap(*args)
                    self.assert_panel_access(result)
                    self.assert_marker()
                    record = (self.prefix / 'share/keenproxy/release').read_text()
                    self.assertIn('variant ' + ('lite' if lite else 'full'), record)
                    self.assertFalse((self.prefix / 'installer-calls').exists())

    def test_explicit_raw_update_rollback_restores_marker_state(self):
        for package_default in (0, 1):
            for lite in (False, True):
                variant_args = ['--lite'] if lite else []
                with self.subTest(package_default=package_default, absent=True, lite=lite):
                    self.setUp()
                    self.raw_state(lite=lite)
                    old = self.binary.read_bytes()
                    self.release('v1.2.4', start=False, lite=lite)
                    self.package_script(package_default)
                    result = self.bootstrap('--raw', '--version', 'v1.2.4', *variant_args)
                    self.assertNotEqual(result.returncode, 0)
                    self.assert_no_marker()
                    self.assertEqual(self.binary.read_bytes(), old)
                    self.assertIn('current v1.2.3',
                                  (self.prefix / 'share/keenproxy/release').read_text())
                with self.subTest(package_default=package_default, present=True, lite=lite):
                    self.setUp()
                    self.release('v1.2.3', lite=lite)
                    self.package_script(0)
                    self.assertEqual(
                        self.bootstrap('--raw', '--version', 'v1.2.3', *variant_args).returncode, 0)
                    marker = self.assert_marker()
                    old = self.binary.read_bytes()
                    self.release('v1.2.4', start=False, lite=lite)
                    self.package_script(package_default)
                    result = self.bootstrap('--raw', '--version', 'v1.2.4', *variant_args)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(marker.read_bytes(), b'1\n')
                    self.assertEqual(self.binary.read_bytes(), old)
                    self.assertIn('current v1.2.3',
                                  (self.prefix / 'share/keenproxy/release').read_text())

    def test_explicit_raw_fresh_failure_removes_staged_marker(self):
        for lite in (False, True):
            with self.subTest(lite=lite):
                self.setUp()
                asset = self.release('v1.2.3', start=False, lite=lite)
                self.package_script(1)
                args = ['--raw'] + (['--lite'] if lite else [])
                result = self.bootstrap(*args)
                self.assertNotEqual(result.returncode, 0)
                self.assert_no_marker()
                self.assertFalse(self.binary.exists())
                self.assertFalse((self.prefix / 'share/keenproxy/release').exists())
                self.assertTrue(asset.exists())

    def test_explicit_raw_uninstall_removes_marker_with_rollback(self):
        self.release('v1.2.3')
        self.package_script(1)
        self.assertEqual(self.bootstrap('--raw', '--version', 'v1.2.3').returncode, 0)
        self.assert_marker()
        binary = self.binary.read_bytes()
        self.command('rm', """
for path in "$@"; do
    [ "$path" != "$KEENPROXY_PREFIX/etc/init.d/S99keenproxy" ] || exit 1
done
exec /bin/rm "$@"
""")
        result = self.bootstrap('--uninstall')
        self.assertNotEqual(result.returncode, 0)
        self.assert_marker()
        self.assertEqual(self.binary.read_bytes(), binary)
        self.command('rm', 'exec /bin/rm "$@"')
        result = self.bootstrap('--uninstall')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_no_marker()
        self.assertFalse(self.binary.exists())


    def test_stage0_raw_fallback_to_stage1_release_bootstrap_stays_raw_without_marker(self):
        self.release('v1.2.3')
        self.bootstrap_script = self.private_bootstrap(0, name='stage0-parent.sh')
        result = self.bootstrap('--version', 'v1.2.3')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_no_marker()
        if self.requests.exists():
            self.requests.unlink()
        asset = self.release('v1.2.4', dry_run="""
if [ -f "$KEENPROXY_PREFIX/preflight-attempted" ]; then
    exit 0
fi
touch "$KEENPROXY_PREFIX/preflight-attempted"
exit 1
""")
        folder = asset.parent
        child = self.private_bootstrap(
            1, self.package_installer(), name='stage1-child.sh')
        (folder / 'bootstrap.sh').write_bytes(child.read_bytes())
        self.add_package_assets('v1.2.4')
        result = self.bootstrap('--version', 'v1.2.4')
        self.assert_panel_access(result)
        self.assert_no_marker()
        self.assertEqual(self.binary.read_bytes(), asset.read_bytes())
        self.assertIn('current v1.2.4',
                      (self.prefix / 'share/keenproxy/release').read_text())
        self.assertFalse((self.prefix / 'installer-calls').exists())
        requests = self.requests.read_text()
        self.assertIn('/v1.2.4/bootstrap.sh', requests)
        self.assertNotIn('/main/tools/package-install.sh', requests)


class ImplicitMigrationLockTest(PackageBootstrapFixture):
    record_path = 'share/keenproxy/release'

    def setUp(self):
        super().setUp()
        self.raw_state(tag='v1.2.3', lite=False)
        self.release('v1.2.4')
        self.add_package_assets('v1.2.4')
        self.package_script(1)

    def snapshot(self):
        return (self.binary.read_bytes(),
                (self.prefix / self.record_path).read_bytes())

    def assert_lock_available_and_clean(self):
        lock = self.prefix / 'var/lib/keenproxy/updates/job.lock'
        self.assertTrue(lock.is_file() and not lock.is_symlink(), lock)
        self.assertEqual(lock.stat().st_mode & 0o777, 0o600)
        self.assertEqual(lock.parent.stat().st_mode & 0o777, 0o700)
        fd = os.open(lock, os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        finally:
            os.close(fd)
        for relative in ('var/lock/keenproxy-install.lock',
                         'var/run/keenproxy/action.lock'):
            path = self.prefix / relative
            self.assertFalse(path.exists() or path.is_symlink(), path)

    def test_implicit_migration_rechecks_raw_only_opt_out_during_fetch_before_installer(self):
        old_binary, old_record = self.snapshot()
        saved = self.commands / 'fixture-curl'
        saved.write_text((self.commands / 'curl').read_text())
        saved.chmod(0o755)
        self.command('curl', f"""
case "$*" in
    *'/v1.2.4/SHA256SUMS'*) printf '1\\n' > "$KEENPROXY_PREFIX/share/keenproxy/raw-only" ;;
esac
exec sh "{saved}" "$@"
""")
        result = self.bootstrap('--version', 'v1.2.4')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('raw-only opt-out was saved during migration preflight', result.stderr)
        self.assertEqual((self.prefix / 'share/keenproxy/raw-only').read_bytes(), b'1\n')
        self.assertFalse((self.prefix / 'installer-calls').exists())
        self.assertEqual(self.snapshot(), (old_binary, old_record))
        self.assertFalse((self.prefix / 'share/keenproxy/package-owner').exists())
        self.assertFalse((self.prefix / 'share/keenproxy/migration-in-progress').exists())
        requests = self.requests.read_text()
        self.assertIn('/main/tools/package-install.sh', requests)
        self.assertIn('/releases/download/v1.2.4/SHA256SUMS', requests)

    def test_implicit_migration_refuses_held_shared_job_lock_and_keeps_inode(self):
        old_binary, old_record = self.snapshot()
        lock = self.prefix / 'var/lib/keenproxy/updates/job.lock'
        lock.parent.mkdir(parents=True, mode=0o700)
        lock.write_text('')
        lock.chmod(0o600)
        inode = lock.stat().st_ino
        fd = os.open(lock, os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            result = self.bootstrap('--version', 'v1.2.4')
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('updater job lock is busy or in use', result.stderr)
            self.assertFalse((self.prefix / 'installer-calls').exists())
            self.assertFalse((self.prefix / 'share/keenproxy/raw-only').exists())
            self.assertEqual(self.snapshot(), (old_binary, old_record))
            self.assertFalse((self.prefix / 'share/keenproxy/package-owner').exists())
            self.assertTrue(lock.is_file() and not lock.is_symlink())
            self.assertEqual(lock.stat().st_ino, inode)
            requests = self.requests.read_text()
            self.assertIn('/main/tools/package-install.sh', requests)
            self.assertIn('/releases/download/v1.2.4/SHA256SUMS', requests)
        finally:
            os.close(fd)

        body = (
            'if [ -e /proc/self/fd/7 ] || [ -e /dev/fd/7 ]; then\n'
            '    echo leaked-job-lock-fd >&2\n'
            '    exit 61\n'
            'fi\n'
            'echo fixture-installer "$*" >> "$KEENPROXY_PREFIX/installer-calls"')
        self.bootstrap_script = self.private_bootstrap(1, self.package_installer(body))
        result = self.bootstrap('--version', 'v1.2.4')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('leaked-job-lock-fd', result.stderr)
        self.assertEqual(self.installer_calls(), [
            'fixture-installer --migrate --version v1.2.4 '
            '--expect-current v1.2.3 --expect-variant full'])
        self.assertEqual(lock.stat().st_ino, inode)
        self.assert_no_marker()

    def test_implicit_migration_requires_flock_without_provisioning(self):
        old_binary, old_record = self.snapshot()
        self.executable(self.prefix / 'bin/opkg',
                        'case "$*" in *update*|*install*) touch "$KEENPROXY_PREFIX/unexpected-opkg" ;; esac\nexit 0')
        result = self.install_without_system_flock(
            '--version', 'v1.2.4', packaged='missing-flock')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('flock is required for package migration', result.stderr)
        self.assertFalse((self.prefix / 'installer-calls').exists())
        self.assertFalse((self.prefix / 'unexpected-opkg').exists())
        self.assertFalse((self.prefix / 'share/keenproxy/raw-only').exists())
        self.assertEqual(self.snapshot(), (old_binary, old_record))
        requests = self.requests.read_text()
        self.assertIn('/main/tools/package-install.sh', requests)
        self.assertIn('/releases/download/v1.2.4/SHA256SUMS', requests)

    def test_explicit_raw_rejects_held_shared_job_lock_without_state_changes(self):
        for prior_marker in (False, True):
            with self.subTest(prior_marker=prior_marker):
                self.setUp()
                if prior_marker:
                    result = self.bootstrap('--raw', '--version', 'v1.2.3')
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assert_marker()
                else:
                    self.assert_no_marker()
                old_binary, old_record = self.snapshot()
                lock = self.prefix / 'var/lib/keenproxy/updates/job.lock'
                lock.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                if not lock.exists():
                    lock.write_text('')
                lock.chmod(0o600)
                inode = lock.stat().st_ino
                marker_bytes = ((self.prefix / 'share/keenproxy/raw-only').read_bytes()
                                if prior_marker else None)
                fd = os.open(lock, os.O_RDWR)
                try:
                    fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                    result = self.bootstrap('--raw', '--version', 'v1.2.4')
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('updater job lock is busy or in use', result.stderr)
                    self.assertFalse((self.prefix / 'installer-calls').exists())
                    self.assertEqual(self.snapshot(), (old_binary, old_record))
                    if prior_marker:
                        self.assertEqual(
                            (self.prefix / 'share/keenproxy/raw-only').read_bytes(),
                            marker_bytes)
                    else:
                        self.assert_no_marker()
                    self.assertTrue((self.prefix / 'running').exists())
                    self.assertEqual(lock.stat().st_ino, inode)
                finally:
                    os.close(fd)
                self.assert_lock_available_and_clean()
                result = self.bootstrap('--raw', '--version', 'v1.2.4')
                self.assert_panel_access(result)
                self.assert_marker()
                self.assertFalse((self.prefix / 'installer-calls').exists())
                self.assertNotIn('/main/tools/package-install.sh',
                                 self.requests.read_text())

    def test_explicit_raw_lock_held_through_snapshot_and_rollback_preserves_prior_marker(self):
        self.package_script(0)
        result = self.bootstrap('--raw', '--version', 'v1.2.3')
        self.assertEqual(result.returncode, 0, result.stderr)
        marker = self.assert_marker()
        old_binary, old_record = self.snapshot()
        candidate = self.release('v1.2.5', start=False)
        probe = ('#!/bin/sh\n'
                 'if [ -e /proc/self/fd/7 ] || [ -e /dev/fd/7 ]; then\n'
                 '    touch "$KEENPROXY_PREFIX/service-saw-fd7"\n'
                 'fi\n')
        for service_path in (self.service, candidate.parent / 'S99keenproxy'):
            text = service_path.read_text()
            self.assertTrue(text.startswith('#!/bin/sh\n'))
            service_path.write_text(probe + text[len('#!/bin/sh\n'):])
        self.add_package_assets('v1.2.5')
        self.package_script(1)
        self.command('cp', '''
case "$*" in
    *'/share/keenproxy/raw-only'*)
        python3 - "$KEENPROXY_PREFIX/var/lib/keenproxy/updates/job.lock" \\
            "$KEENPROXY_PREFIX/lock-probes" <<'PLOCK'
import fcntl
import os
import sys
fd = os.open(sys.argv[1], os.O_RDWR)
try:
    fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
    result = 'granted'
except BlockingIOError:
    result = 'blocked'
finally:
    os.close(fd)
with open(sys.argv[2], 'a') as out:
    out.write(result + '\\n')
PLOCK
        ;;
esac
exec /bin/cp "$@"
''')
        result = self.bootstrap('--raw', '--version', 'v1.2.5')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.prefix / 'lock-probes').read_text().splitlines(),
                         ['blocked', 'blocked'])
        self.assertEqual(marker.read_bytes(), b'1\n')
        self.assertEqual(self.snapshot(), (old_binary, old_record))
        self.assertTrue((self.prefix / 'running').exists())
        self.assertFalse((self.prefix / 'service-saw-fd7').exists())
        self.assert_lock_available_and_clean()

    def test_legacy_worker_ignores_held_exclusive_job_lock(self):
        self.assert_no_marker()
        old_binary, _ = self.snapshot()
        lock = self.prefix / 'var/lib/keenproxy/updates/job.lock'
        lock.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        if not lock.exists():
            lock.write_text('')
        lock.chmod(0o600)
        inode = lock.stat().st_ino
        fd = os.open(lock, os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            result = self.bootstrap(
                '--version', 'v1.2.4', '--expect-current', 'v1.2.3',
                '--expect-variant', 'full', '--no-pkg-install')
            self.assert_panel_access(result)
            self.assertNotEqual(self.binary.read_bytes(), old_binary)
            self.assertIn('current v1.2.4',
                          (self.prefix / self.record_path).read_text())
            self.assert_no_marker()
            self.assertFalse((self.prefix / 'installer-calls').exists())
            self.assertNotIn('/main/tools/package-install.sh',
                             self.requests.read_text())
            self.assertEqual(lock.stat().st_ino, inode)
        finally:
            os.close(fd)

    def test_implicit_migration_rejects_unsafe_job_lock_paths_and_ancestors(self):
        cases = ('lock symlink', 'lock directory', 'updates symlink',
                 'world-writable directory', 'world-writable lock', 'ancestor symlink')
        for name in cases:
            with self.subTest(name=name):
                self.setUp()
                old_binary, old_record = self.snapshot()
                parent = self.prefix / 'var/lib/keenproxy'
                lock = parent / 'updates/job.lock'
                external = self.root / 'external-lock'
                external.write_text('external unchanged\n')
                if name != 'ancestor symlink':
                    parent.mkdir(parents=True, mode=0o700)
                if name == 'lock symlink':
                    lock.parent.mkdir(mode=0o700)
                    lock.symlink_to(external)
                elif name == 'lock directory':
                    lock.mkdir(parents=True, mode=0o700)
                elif name == 'updates symlink':
                    external_dir = self.root / 'external-updates'
                    external_dir.mkdir(mode=0o700)
                    (parent / 'updates').symlink_to(external_dir)
                elif name == 'world-writable directory':
                    lock.parent.mkdir(mode=0o777)
                    lock.parent.chmod(0o777)
                    lock.write_text('')
                    lock.chmod(0o600)
                elif name == 'world-writable lock':
                    lock.parent.mkdir(mode=0o700)
                    lock.write_text('')
                    lock.chmod(0o666)
                else:
                    # Replace the lib ancestor with a symlink outside the prefix.
                    (self.prefix / 'var').mkdir(mode=0o700, exist_ok=True)
                    external_dir = self.root / 'external-lib'
                    external_dir.mkdir(mode=0o700)
                    (self.prefix / 'var/lib').symlink_to(external_dir)
                result = self.bootstrap('--version', 'v1.2.4')
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('unsafe updater job lock', result.stderr)
                self.assertFalse((self.prefix / 'installer-calls').exists())
                self.assertFalse((self.prefix / 'share/keenproxy/raw-only').exists())
                self.assertEqual(self.snapshot(), (old_binary, old_record))
                self.assertEqual(external.read_text(), 'external unchanged\n')
                if name == 'lock symlink':
                    self.assertTrue(lock.is_symlink())
                if name == 'updates symlink':
                    self.assertTrue((parent / 'updates').is_symlink())
                if name == 'ancestor symlink':
                    self.assertTrue((self.prefix / 'var/lib').is_symlink())


class StandaloneExplicitRawLockTest(PackageBootstrapFixture):
    def assert_lock_available_and_clean(self):
        lock = self.prefix / 'var/lib/keenproxy/updates/job.lock'
        self.assertTrue(lock.is_file() and not lock.is_symlink(), lock)
        self.assertEqual(lock.stat().st_mode & 0o777, 0o600)
        self.assertEqual(lock.parent.stat().st_mode & 0o777, 0o700)
        fd = os.open(lock, os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        finally:
            os.close(fd)
        for relative in ('var/lock/keenproxy-install.lock',
                         'var/run/keenproxy/action.lock'):
            path = self.prefix / relative
            self.assertFalse(path.exists() or path.is_symlink(), path)

    def test_standalone_fresh_explicit_raw_rejects_held_job_lock_before_install(self):
        self.release('v1.2.3')
        lock = self.prefix / 'var/lib/keenproxy/updates/job.lock'
        lock.parent.mkdir(parents=True, mode=0o700)
        lock.write_text('')
        lock.chmod(0o600)
        fd = os.open(lock, os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            result = self.bootstrap('--raw', '--version', 'v1.2.3')
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('updater job lock is busy or in use', result.stderr)
            self.assertFalse(self.binary.exists())
            self.assertFalse(self.config.exists())
            self.assertFalse((self.prefix / 'share/keenproxy/release').exists())
            self.assertFalse((self.prefix / 'share/keenproxy/raw-only').exists())
            self.assertFalse(self.service.exists())
            self.assertFalse((self.prefix / 'running').exists())
            self.assertFalse((self.prefix / 'installer-calls').exists())
        finally:
            os.close(fd)
        result = self.bootstrap('--raw', '--version', 'v1.2.3')
        self.assert_panel_access(result)
        self.assert_marker()
        self.assertTrue(self.binary.exists())
        self.assert_lock_available_and_clean()

    def test_standalone_fresh_explicit_raw_fails_before_install_if_lock_path_unsafe(self):
        self.release('v1.2.3')
        (self.prefix / 'var').mkdir(mode=0o700, exist_ok=True)
        (self.prefix / 'var/lib').write_text('not a directory\\n')
        result = self.bootstrap('--raw', '--version', 'v1.2.3')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('unsafe updater job lock directory', result.stderr)
        self.assertFalse(self.binary.exists())
        self.assertFalse(self.config.exists())
        self.assertFalse((self.prefix / 'share/keenproxy/release').exists())
        self.assertFalse((self.prefix / 'share/keenproxy/raw-only').exists())
        self.assertFalse(self.service.exists())
        self.assertFalse((self.prefix / 'running').exists())
        self.assertFalse((self.prefix / 'installer-calls').exists())

    def test_standalone_fresh_explicit_raw_without_flock_fails_before_mutation(self):
        self.release('v1.2.3')
        result = self.install_without_system_flock(
            '--raw', '--version', 'v1.2.3', '--no-pkg-install',
            packaged='missing-flock')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('flock', result.stderr)
        self.assertFalse(self.binary.exists())
        self.assertFalse(self.config.exists())
        self.assertFalse((self.prefix / 'share/keenproxy/release').exists())
        self.assertFalse((self.prefix / 'share/keenproxy/raw-only').exists())
        self.assertFalse(self.service.exists())
        self.assertFalse((self.prefix / 'running').exists())
        self.assertFalse((self.prefix / 'installer-calls').exists())

    def test_standalone_fresh_explicit_raw_provisions_flock_then_locks_preference(self):
        self.release('v1.2.3')
        self.executable(self.prefix / 'bin/opkg', """
case "$*" in
    *status*) exit 0 ;;
esac
printf '%s\\n' "$*" >> "$KEENPROXY_PREFIX/package-calls"
case "$*" in
    update) exit 0 ;;
    'install flock') ln -s "$FIXTURE_FLOCK" "$PACKAGED_FLOCK" ;;
    *) exit 2 ;;
esac""")
        result = self.install_without_system_flock(
            '--raw', '--version', 'v1.2.3', packaged='bin/flock')
        self.assert_panel_access(result)
        self.assert_marker()
        self.assertTrue(self.binary.exists())
        self.assertEqual((self.prefix / 'package-calls').read_text().splitlines(),
                         ['update', 'install flock'])
        self.assert_lock_available_and_clean()



class PackageHandoffErrorTest(PackageBootstrapFixture):
    def test_pinned_installer_digest_mismatch_refuses_execution(self):
        self.release('v1.2.3')
        self.add_package_assets('v1.2.3')
        self.package_installer()
        self.package_script(1, '0' * 64)
        result = self.bootstrap('--version', 'v1.2.3')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('integrity error', result.stderr)
        self.assertIn('SHA256 mismatch', result.stderr)
        self.assertNotIn('--raw', result.stderr)
        self.assertFalse((self.prefix / 'installer-calls').exists())
        self.assertIn('/main/tools/package-install.sh', self.requests.read_text())
        self.assertNotIn('/releases/download/', self.requests.read_text())

    def test_unconfirmed_installer_pin_fails_before_network(self):
        self.release('v1.2.3')
        self.add_package_assets('v1.2.3')
        self.bootstrap_script = self.private_bootstrap(1, 'UNCONFIRMED', name='unconfirmed.sh')
        result = self.bootstrap('--version', 'v1.2.3')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('integrity error', result.stderr)
        self.assertIn('unconfirmed', result.stderr)
        self.assertFalse(self.requests.exists())
        self.assertFalse((self.prefix / 'installer-calls').exists())

    def test_pinned_historical_tag_uses_main_installer_not_release_script(self):
        poisoned = self.release('v0.9.3').parent
        self.add_package_assets('v0.9.3')
        self.add_poisoned_release_script(poisoned)
        self.package_script(1)
        result = self.bootstrap('--version', 'v0.9.3')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.installer_calls(), ['fixture-installer --version v0.9.3'])
        self.assertFalse((self.prefix / 'poisoned-release-script').exists())
        requests = self.requests.read_text()
        self.assertIn('/main/tools/package-install.sh', requests)
        self.assertIn('/v0.9.3/SHA256SUMS', requests)
        self.assertNotIn('/v0.9.3/package-install.sh', requests)
        self.assertNotIn('/v0.9.3/keenproxy.pem', requests)
        self.assertNotIn('/v0.9.3/Packages.gz', requests)
        self.assert_no_marker()

    def test_missing_target_package_assets_suggest_raw_only_for_fresh(self):
        self.release('v1.2.3')
        self.package_script(1)
        result = self.bootstrap('--version', 'v1.2.3')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('dependency error', result.stderr)
        self.assertIn('missing target package assets', result.stderr)
        self.assertIn('--raw', result.stderr)
        self.assertFalse((self.prefix / 'installer-calls').exists())
        self.assertFalse(self.binary.exists())
        self.assertFalse((self.prefix / 'etc/init.d/S99keenproxy').exists())
        self.assert_no_marker()

    def test_missing_target_package_assets_without_raw_suggestion_for_existing_raw(self):
        self.raw_state()
        self.release('v1.2.4')
        self.package_script(1)
        result = self.bootstrap('--version', 'v1.2.4')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('missing target package assets', result.stderr)
        self.assertNotIn('--raw', result.stderr)
        self.assertFalse((self.prefix / 'installer-calls').exists())
        self.assertIn('current v1.2.3',
                      (self.prefix / 'share/keenproxy/release').read_text())
        self.assert_no_marker()

    def test_unsupported_architecture_does_not_suggest_raw_for_fresh(self):
        self.release('v1.2.3')
        self.package_script(1)
        self.env['CPU'] = 'riscv64'
        result = self.bootstrap('--version', 'v1.2.3')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('missing target package assets', result.stderr)
        self.assertNotIn('--raw', result.stderr)

    def test_missing_package_manager_distinguishes_fresh_and_existing(self):
        self.release('v1.2.3')
        self.add_package_assets('v1.2.3')
        (self.prefix / 'bin/opkg').unlink()
        self.package_script(1)
        fresh = self.bootstrap('--version', 'v1.2.3')
        self.assertNotEqual(fresh.returncode, 0)
        self.assertIn('dependency error', fresh.stderr)
        self.assertIn('missing package manager', fresh.stderr)
        self.assertIn('--raw', fresh.stderr)
        self.assertFalse((self.prefix / 'installer-calls').exists())
        fresh_requests = self.requests_list()
        self.assertIn('https://raw.githubusercontent.com/ordo-systems/keen-proxy/main/tools/package-install.sh',
                      fresh_requests)
        self.assertFalse(any(url.endswith('/keenproxy.pem') for url in fresh_requests))

        self.setUp()
        self.release('v1.2.3')
        self.raw_state()
        self.release('v1.2.4')
        self.add_package_assets('v1.2.4')
        (self.prefix / 'bin/opkg').unlink()
        self.package_script(1)
        existing = self.bootstrap('--version', 'v1.2.4')
        self.assertNotEqual(existing.returncode, 0)
        self.assertIn('missing package manager', existing.stderr)
        self.assertNotIn('--raw', existing.stderr)
        self.assertFalse((self.prefix / 'installer-calls').exists())
        self.assert_no_marker()

    def test_corrupt_empty_and_mixed_target_manifests_are_integrity_errors(self):
        cases = (
            ('malformed', lambda lines: [
                'not-a-digest  Packages.gz' if line.endswith('  Packages.gz') else line
                for line in lines]),
            ('empty', lambda lines: []),
            ('mixed missing and bad', lambda lines: [
                'not-a-digest  keenproxy.pem' if line.endswith('  keenproxy.pem')
                else line for line in lines if not line.endswith('  Packages.gz')]),
            ('duplicate required', lambda lines: lines + [
                line for line in lines if line.endswith('  Packages.gz')]),
        )
        for name, mutate in cases:
            with self.subTest(name=name):
                self.setUp()
                self.release('v1.2.3')
                folder = self.add_package_assets('v1.2.3')
                self.rewrite_manifest(folder, mutate)
                self.package_script(1)
                result = self.bootstrap('--version', 'v1.2.3')
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('integrity error', result.stderr)
                self.assertIn('corrupt target package asset manifest', result.stderr)
                self.assertNotIn('--raw', result.stderr)
                self.assertFalse((self.prefix / 'installer-calls').exists())

    def test_package_installer_owns_feed_verification_without_redundant_download(self):
        self.release('v1.2.3')
        folder = self.add_package_assets('v1.2.3')
        (folder / 'keenproxy.pem').write_text('tampered but not fetched by bootstrap\n')
        self.package_script(1)
        result = self.bootstrap('--version', 'v1.2.3')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.installer_calls(), ['fixture-installer --version v1.2.3'])
        requests = self.requests.read_text()
        self.assertIn('/releases/download/v1.2.3/SHA256SUMS', requests)
        self.assertNotIn('/v1.2.3/keenproxy.pem', requests)
        self.assertNotIn('/v1.2.3/Packages.gz', requests)

    def test_network_failure_is_distinct_and_never_suggests_raw(self):
        for failing in ('main/tools/package-install.sh', 'v1.2.3/SHA256SUMS'):
            with self.subTest(failing=failing):
                self.setUp()
                self.release('v1.2.3')
                self.add_package_assets('v1.2.3')
                self.package_script(1)
                saved = self.commands / 'fixture-curl'
                saved.write_text((self.commands / 'curl').read_text())
                saved.chmod(0o755)
                self.command('curl', f'''
case "$*" in
    *{failing}*) echo 'fixture network down' >&2; exit 6 ;;
esac
exec sh "{saved}" "$@"
''')
                result = self.bootstrap('--version', 'v1.2.3')
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('network error', result.stderr)
                self.assertIn('download failed', result.stderr)
                self.assertNotIn('--raw', result.stderr)
                self.assertFalse((self.prefix / 'installer-calls').exists())
                self.assert_no_marker()

    def test_invalid_and_unsafe_raw_only_markers_are_rejected_before_network(self):
        marker = self.prefix / 'share/keenproxy/raw-only'
        marker.parent.mkdir(parents=True)
        self.release('v1.2.3')
        self.add_package_assets('v1.2.3')
        self.package_script(1)
        cases = {
            'content': lambda: marker.write_bytes(b'1'),
            'extra newline': lambda: marker.write_bytes(b'1\n\n'),
            'zero': lambda: marker.write_bytes(b'0\n'),
            'symlink': lambda: marker.symlink_to(self.root / 'target'),
            'directory': lambda: marker.mkdir(),
        }
        for name, create in cases.items():
            with self.subTest(name=name):
                if marker.exists() or marker.is_symlink():
                    if marker.is_dir() and not marker.is_symlink():
                        marker.rmdir()
                    else:
                        marker.unlink()
                create()
                before = self.requests.exists()
                result = self.bootstrap('--version', 'v1.2.3')
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('raw-only', result.stderr)
                self.assertEqual(self.requests.exists(), before)
                self.assertFalse((self.prefix / 'installer-calls').exists())


class PackageOwnershipTest(PackageBootstrapFixture):
    def make_package_managed(self, owner='keenproxy\n'):
        lite = owner.strip() == 'keenproxy-lite'
        return self.managed_state(owner=owner, variant='lite' if lite else 'full')

    def test_managed_package_never_runs_raw_and_uses_installer(self):
        for package_default in (0, 1):
            with self.subTest(package_default=package_default):
                self.setUp()
                binary, service, _ = self.make_package_managed('keenproxy-lite\n')
                old = binary.read_bytes()
                self.package_script(package_default)
                result = self.bootstrap('--version', 'v1.2.4')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.installer_calls(), [
                    'fixture-installer --upgrade --version v1.2.4 '
                    '--expect-current v1.2.3 --expect-variant lite'])
                self.assertEqual(binary.read_bytes(), old)
                self.assertEqual(service.read_text(), '#!/bin/sh\n# KeenProxy Entware service\nexit 0\n')
                self.assert_no_marker()
                requests = self.requests.read_text()
                self.assertNotIn('/releases/download/v1.2.4/keenproxy-linux-', requests)
                self.assertNotIn('/releases/download/v1.2.4/keenproxy-lite-linux-', requests)
                self.assertNotIn('/v1.2.4/S99keenproxy', requests)
                self.assertNotIn('/v1.2.4/install.sh', requests)

    def test_managed_cli_upgrade_entware_full_lite_both_stages(self):
        for package_default in (0, 1):
            for variant in ('full', 'lite'):
                with self.subTest(package_default=package_default, variant=variant):
                    self.setUp()
                    owner = 'keenproxy-lite\n' if variant == 'lite' else 'keenproxy\n'
                    binary, service, share = self.managed_state(owner=owner, variant=variant)
                    old = binary.read_bytes()
                    old_service = service.read_text()
                    self.package_script(package_default)
                    result = self.bootstrap('--version', 'v1.2.4')
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(self.installer_calls(), [
                        f'fixture-installer --upgrade --version v1.2.4 '
                        f'--expect-current v1.2.3 --expect-variant {variant}'])
                    self.assertEqual(binary.read_bytes(), old)
                    self.assertEqual(service.read_text(), old_service)
                    self.assertEqual((share / 'release').read_text(),
                                     f'current v1.2.3\nprevious \nvariant {variant}\n')
                    self.assertEqual((share / 'package-owner').read_text(), owner)
                    self.assert_no_marker()
                    requests = self.requests.read_text()
                    self.assertIn('/main/tools/package-install.sh', requests)
                    self.assertIn('/releases/download/v1.2.4/SHA256SUMS', requests)
                    for raw_asset in ('keenproxy-linux-arm64', 'keenproxy-lite-linux-arm64',
                                      'S99keenproxy', 'install.sh'):
                        self.assertNotIn('/releases/download/v1.2.4/' + raw_asset, requests)

    def test_managed_lite_explicit_flag_is_forwarded(self):
        self.managed_state(owner='keenproxy-lite\n', variant='lite')
        self.package_script(1)
        result = self.bootstrap('--version', 'v1.2.4', '--lite')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.installer_calls(), [
            'fixture-installer --upgrade --version v1.2.4 '
            '--expect-current v1.2.3 --expect-variant lite --lite'])

    def test_managed_record_owner_inconsistency_and_variant_switch_fail_before_network(self):
        cases = (
            ('owner lite record full', 'keenproxy-lite\n', 'full', ()),
            ('owner full record lite', 'keenproxy\n', 'lite', ()),
            ('variant switch on full', 'keenproxy\n', 'full', ('--lite',)),
        )
        for name, owner, variant, extra in cases:
            with self.subTest(name=name):
                self.setUp()
                binary, _, _ = self.managed_state(owner=owner, variant=variant)
                old = binary.read_bytes()
                self.package_script(0)
                result = self.bootstrap('--version', 'v1.2.4', *extra)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(self.requests.exists())
                self.assertFalse((self.prefix / 'installer-calls').exists())
                self.assertEqual(binary.read_bytes(), old)
                self.assert_no_marker()
                if extra:
                    self.assertIn('cannot switch package variants in place', result.stderr)
                else:
                    self.assertIn('package ownership marker and installed variant differ',
                                  result.stderr)

    def test_managed_missing_or_invalid_release_record_fails_before_network(self):
        for name, mutate in (
                ('missing', lambda path: path.unlink()),
                ('invalid tag', lambda path: path.write_text(
                    'current vnext\nprevious \nvariant full\n')),
                ('invalid variant', lambda path: path.write_text(
                    'current v1.2.3\nprevious \nvariant other\n'))):
            with self.subTest(name=name):
                self.setUp()
                binary, _, share = self.managed_state()
                old = binary.read_bytes()
                mutate(share / 'release')
                self.package_script(1)
                result = self.bootstrap('--version', 'v1.2.4')
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('installed', result.stderr)
                self.assertFalse(self.requests.exists())
                self.assertFalse((self.prefix / 'installer-calls').exists())
                self.assertEqual(binary.read_bytes(), old)
                self.assert_no_marker()

    def test_managed_package_rejects_raw_writes_and_raw_uninstall(self):
        self.make_package_managed()
        self.package_script(1)
        before = self.binary.read_bytes()
        for args in (('--raw', '--version', 'v1.2.4'), ('--uninstall',),
                     ('--version', 'v1.2.4', '--expect-current', 'v1.2.3',
                      '--expect-variant', 'full', '--no-pkg-install')):
            with self.subTest(args=args):
                result = self.bootstrap(*args)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('package-managed', result.stderr)
                self.assertEqual(self.binary.read_bytes(), before)
                self.assertTrue((self.prefix / 'etc/init.d/S99keenproxy').exists())
                self.assertFalse((self.prefix / 'installer-calls').exists())
        self.assertIn('targeted package manager', self.bootstrap('--uninstall').stderr)
        self.assertFalse(self.requests.exists())

    def test_invalid_package_owner_marker_is_rejected(self):
        self.raw_state()
        owner = self.prefix / 'share/keenproxy/package-owner'
        self.package_script(1)
        for name, create in (
                ('empty', lambda: owner.write_text('')),
                ('unknown', lambda: owner.write_text('other\n')),
                ('symlink', lambda: owner.symlink_to(self.root / 'other')),
                ('directory', lambda: owner.mkdir())):
            with self.subTest(name=name):
                if owner.exists() or owner.is_symlink():
                    if owner.is_dir() and not owner.is_symlink():
                        owner.rmdir()
                    else:
                        owner.unlink()
                create()
                result = self.bootstrap('--version', 'v1.2.3')
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('package-managed', result.stderr)
                self.assertFalse(self.requests.exists())
                self.assertFalse((self.prefix / 'installer-calls').exists())

    def test_transaction_barriers_and_partial_files_block_without_network(self):
        self.raw_state()
        self.package_script(1)
        for barrier in ('migration-in-progress', 'package-install-in-progress'):
            with self.subTest(barrier=barrier):
                path = self.prefix / 'share/keenproxy' / barrier
                path.write_text('transaction\n')
                result = self.bootstrap('--version', 'v1.2.4')
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('package transaction', result.stderr)
                self.assertFalse(self.requests.exists())
                path.unlink()

        self.setUp()
        self.package_script(1)
        (self.prefix / 'share/keenproxy').mkdir(parents=True)
        (self.prefix / 'share/keenproxy/release').write_text('current v1.2.3\nvariant full\n')
        result = self.bootstrap('--version', 'v1.2.3')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('ambiguous', result.stderr)
        self.assertFalse(self.requests.exists())



    def test_missing_target_assets_raw_hint_requires_compatible_binary_and_service(self):
        for removed in ('keenproxy-linux-arm64', 'S99keenproxy'):
            with self.subTest(removed=removed):
                self.setUp()
                self.release('v1.2.3')
                folder = self.add_package_assets('v1.2.3')
                self.rewrite_manifest(folder, lambda lines: [
                    line for line in lines
                    if not line.endswith(('  ' + removed, '  keenproxy.pem'))])
                self.package_script(1)
                result = self.bootstrap('--version', 'v1.2.3')
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('missing target package assets', result.stderr)
                self.assertIn('keenproxy.pem', result.stderr)
                self.assertNotIn('--raw', result.stderr)
                self.assertFalse((self.prefix / 'installer-calls').exists())

    def test_failed_mktemp_leaves_no_root_or_release_writes(self):
        self.release('v1.2.3')
        self.add_package_assets('v1.2.3')
        self.package_script(1)
        self.command('mktemp', 'echo mktemp-failed >&2; exit 1')
        before = sorted(str(path.relative_to(self.root)) for path in self.root.rglob('*')
                        if not str(path.relative_to(self.root)).startswith(('commands', 'mirror')))
        result = self.bootstrap('--version', 'v1.2.3')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('could not create package work directory', result.stderr)
        after = sorted(str(path.relative_to(self.root)) for path in self.root.rglob('*')
                       if not str(path.relative_to(self.root)).startswith(('commands', 'mirror')))
        self.assertEqual(before, after)
        self.assertFalse(self.requests.exists())
        self.assertFalse((self.prefix / 'installer-calls').exists())
        self.assertFalse(self.binary.exists())
        self.assert_no_marker()

    def test_linked_package_work_directory_is_rejected_before_network(self):
        self.release('v1.2.3')
        self.add_package_assets('v1.2.3')
        self.package_script(1)
        external = self.root / 'external-tmp'
        external.mkdir()
        (self.prefix / 'tmp').symlink_to(external)
        result = self.bootstrap('--version', 'v1.2.3')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('unsupported symlink package work directory: tmp', result.stderr)
        self.assertFalse(self.requests.exists())
        self.assertFalse((self.prefix / 'installer-calls').exists())
        self.assertEqual(list(external.iterdir()), [])
        self.assertFalse(self.binary.exists())
        self.assert_no_marker()


class PackageDatabaseOwnershipTest(PackageBootstrapFixture):
    def test_entware_package_database_guard_blocks_raw_writes_without_provisioning(self):
        self.release('v1.2.3')
        self.raw_state()
        self.executable(self.prefix / 'bin/opkg', """
printf '%s\n' "$*" >> "$KEENPROXY_PREFIX/opkg-calls"
case "$*" in
    *' status keenproxy') printf 'Package: keenproxy\nStatus: install user installed\n' ;;
    *' status keenproxy-lite') exit 0 ;;
    *) exit 2 ;;
esac
""")
        old = self.binary.read_bytes()
        for args in (('--raw', '--version', 'v1.2.3'),
                     ('--uninstall',),
                     ('--version', 'v1.2.4', '--expect-current', 'v1.2.3',
                      '--expect-variant', 'full', '--no-pkg-install')):
            with self.subTest(args=args):
                result = self.bootstrap(*args)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('package-managed', result.stderr)
                self.assertIn('package database', result.stderr)
                self.assertEqual(self.binary.read_bytes(), old)
                self.assertFalse(self.requests.exists())
        calls = (self.prefix / 'opkg-calls').read_text().splitlines()
        self.assertTrue(calls)
        self.assertTrue(all(' status keenproxy' in call for call in calls), calls)
        self.assertFalse(any('update' in call or 'install' in call for call in calls), calls)

    def test_entware_package_database_query_failure_blocks_raw_writes(self):
        self.release('v1.2.3')
        self.raw_state()
        self.executable(self.prefix / 'bin/opkg', 'exit 3')
        result = self.bootstrap('--raw', '--version', 'v1.2.3')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('ambiguous package-managed ownership', result.stderr)
        self.assertFalse(self.requests.exists())

    def test_openwrt_apk_package_database_guard_without_provisioning(self):
        fixture = OpenWrtPackageTest('test_opkg_and_apk_defaults_use_platform_signing_assets')
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.write_release('25.12.3')
        (fixture.prefix / 'bin/opkg').unlink()
        fixture.executable(fixture.prefix / 'usr/bin/apk', """
printf '%s\n' "$*" >> "$KEENPROXY_PREFIX/apk-calls"
case "$*" in
    *' list --installed keenproxy') printf 'keenproxy-1.2.3-r1 aarch64_generic {fixture} [installed]\n' ;;
    *' list --installed keenproxy-lite') exit 0 ;;
    *) exit 2 ;;
esac
""")
        fixture.executable(fixture.prefix / 'usr/bin/keenproxy', 'exit 0')
        fixture.executable(fixture.prefix / 'etc/init.d/keenproxy',
                           '# KeenProxy OpenWrt service\nexit 0')
        record = fixture.prefix / 'usr/share/keenproxy/release'
        record.write_text('current v1.2.3\nprevious \nvariant full\n')
        fixture.package_script(0)
        result = fixture.bootstrap('--raw', '--version', 'v1.2.3')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('package-managed', result.stderr)
        self.assertIn('package database', result.stderr)
        self.assertFalse(fixture.requests.exists())
        calls = (fixture.prefix / 'apk-calls').read_text().splitlines()
        self.assertTrue(calls)
        self.assertTrue(all('list --installed keenproxy' in call for call in calls), calls)
        self.assertFalse(any(' add ' in call or ' update' in call or 'del' in call for call in calls))
        self.assertEqual(record.read_text(), 'current v1.2.3\nprevious \nvariant full\n')

    def test_openwrt_opkg_package_database_guard_without_provisioning(self):
        fake = OpenWrtPackageTest('test_opkg_and_apk_defaults_use_platform_signing_assets')
        fake.setUp()
        self.addCleanup(fake.doCleanups)
        fake.executable(fake.prefix / 'bin/opkg', """
printf '%s\n' "$*" >> "$KEENPROXY_PREFIX/opkg-calls"
case "$*" in
    *' status keenproxy') printf 'Package: keenproxy\nStatus: install user installed\n' ;;
    *' status keenproxy-lite') exit 0 ;;
    *) exit 2 ;;
esac
""")
        fake.executable(fake.prefix / 'usr/bin/keenproxy', 'exit 0')
        fake.executable(fake.prefix / 'etc/init.d/keenproxy',
                        '# KeenProxy OpenWrt service\nexit 0')
        record = fake.prefix / 'usr/share/keenproxy/release'
        record.write_text('current v1.2.3\nprevious \nvariant full\n')
        fake.package_script(0)
        result = fake.bootstrap('--uninstall')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('package-managed', result.stderr)
        self.assertFalse(fake.requests.exists())
        calls = (fake.prefix / 'opkg-calls').read_text().splitlines()
        self.assertTrue(calls)
        self.assertTrue(all('status keenproxy' in call for call in calls), calls)
        self.assertFalse(any('update' in call or 'install' in call or 'remove' in call for call in calls))
        self.assertEqual(record.read_text(), 'current v1.2.3\nprevious \nvariant full\n')


class RawLitePreservationTest(PackageBootstrapFixture):
    def test_stage0_rerun_preserves_raw_lite_without_lite_flag(self):
        lite_old = self.release('v1.2.3', lite=True)
        self.package_script(0)
        result = self.bootstrap('--version', 'v1.2.3', '--lite')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.binary.read_bytes(), lite_old.read_bytes())
        lite_next = self.release('v1.2.4', lite=True)
        result = self.bootstrap('--version', 'v1.2.4')
        self.assert_panel_access(result)
        self.assertEqual(self.binary.read_bytes(), lite_next.read_bytes())
        self.assertEqual((self.prefix / 'share/keenproxy/release').read_text(),
                         'current v1.2.4\nprevious v1.2.3\nvariant lite\n')
        self.assertNotIn('/v1.2.4/keenproxy-linux-arm64', self.requests.read_text())
        self.assert_no_marker()

    def test_explicit_raw_lite_update_without_lite_flag_keeps_lite_and_marker(self):
        first = self.release('v1.2.3', lite=True)
        self.mark_start_check(first)
        self.package_script(0)
        result = self.bootstrap('--raw', '--version', 'v1.2.3', '--lite')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_marker()
        candidate = self.release('v1.2.4', lite=True)
        self.mark_start_check(candidate)
        self.package_script(1)
        result = self.bootstrap('--raw', '--version', 'v1.2.4')
        self.assert_panel_access(result)
        self.assertEqual(self.binary.read_bytes(), candidate.read_bytes())
        self.assert_marker()
        self.assertEqual((self.prefix / 'share/keenproxy/release').read_text(),
                         'current v1.2.4\nprevious v1.2.3\nvariant lite\n')
        self.assertNotIn('/v1.2.4/keenproxy-linux-arm64', self.requests.read_text())

    def test_stage1_existing_raw_lite_without_flag_migrates_lite_without_flip(self):
        self.release('v1.2.3', lite=True)
        self.raw_state(tag='v1.2.3', lite=True)
        self.release('v1.2.4', lite=True)
        self.add_package_assets('v1.2.4')
        self.package_script(1)
        result = self.bootstrap('--version', 'v1.2.4')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.installer_calls(), [
            'fixture-installer --migrate --version v1.2.4 '
            '--expect-current v1.2.3 --expect-variant lite'])
        self.assert_no_marker()


class OpenWrtPackageTest(PackageBootstrapFixture):
    prefix_name = 'openwrt'

    def setUp(self):
        super().setUp()
        self.env['KEENPROXY_PLATFORM'] = 'openwrt'
        (self.prefix / 'etc/init.d/rc.unslung').unlink()
        for directory in ('usr/bin', 'usr/sbin', 'usr/share/keenproxy', 'etc/rc.d'):
            (self.prefix / directory).mkdir(parents=True, exist_ok=True)
        (self.prefix / 'etc/opkg.conf').write_text('option check_signature\n')
        self.write_release('24.10.5')
        self.executable(self.prefix / 'sbin/procd', 'exit 0')
        self.executable(self.prefix / 'etc/rc.common', 'exit 0')
        self.executable(self.prefix / 'bin/opkg', 'exit 0')

    def write_release(self, version):
        (self.prefix / 'etc/openwrt_release').write_text(
            f"DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='{version}'\n")

    def release(self, tag, **kwargs):
        asset = super().release(tag, **kwargs)
        (asset.parent / 'keenproxy.openwrt').write_text(
            '# KeenProxy OpenWrt service\n')
        self.write_checksums(asset.parent)
        return asset

    def test_opkg_and_apk_defaults_use_platform_signing_assets(self):
        self.release('v1.2.3')
        self.add_package_assets('v1.2.3')
        self.package_script(1)
        result = self.bootstrap('--version', 'v1.2.3')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.installer_calls(), ['fixture-installer --version v1.2.3'])
        requests = self.requests.read_text()
        self.assertIn('/releases/download/v1.2.3/SHA256SUMS', requests)
        self.assertNotIn('/v1.2.3/keenproxy.pub', requests)
        self.assertNotIn('/v1.2.3/Packages.sig', requests)
        self.assert_no_marker()

        folder = self.mirror / 'v1.2.3'
        self.rewrite_manifest(folder, lambda lines: [
            line for line in lines if not line.endswith('  keenproxy.pub')])
        (self.prefix / 'installer-calls').unlink()
        result = self.bootstrap('--version', 'v1.2.3')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('missing target package assets', result.stderr)
        self.assertIn('keenproxy.pub', result.stderr)
        self.assertFalse((self.prefix / 'installer-calls').exists())

        self.setUp()
        self.write_release('25.12.3')
        (self.prefix / 'bin/opkg').unlink()
        self.executable(self.prefix / 'usr/bin/apk', 'exit 0')
        self.release('v1.2.3')
        self.add_package_assets('v1.2.3')
        self.package_script(1)
        result = self.bootstrap('--version', 'v1.2.3')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.installer_calls(), ['fixture-installer --version v1.2.3'])
        requests = self.requests.read_text()
        self.assertIn('/releases/download/v1.2.3/SHA256SUMS', requests)
        self.assertNotIn('/v1.2.3/keenproxy.pem', requests)
        self.assertNotIn('/v1.2.3/Packages.sig', requests)
        folder = self.mirror / 'v1.2.3'
        self.rewrite_manifest(folder, lambda lines: [
            line for line in lines if not line.endswith('  keenproxy.pem')])
        (self.prefix / 'installer-calls').unlink()
        result = self.bootstrap('--version', 'v1.2.3')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('missing target package assets', result.stderr)
        self.assertIn('keenproxy.pem', result.stderr)
        self.assertFalse((self.prefix / 'installer-calls').exists())

    def test_implicit_migration_uses_openwrt_updater_job_lock(self):
        binary = self.prefix / 'usr/bin/keenproxy'
        service = self.prefix / 'etc/init.d/keenproxy'
        share = self.prefix / 'usr/share/keenproxy'
        self.executable(binary, 'echo old-openwrt')
        self.executable(service, '# KeenProxy OpenWrt service\nexit 0')
        (share / 'release').write_text('current v1.2.3\nprevious \nvariant full\n')
        self.release('v1.2.4')
        self.add_package_assets('v1.2.4')
        self.package_script(1)
        lock = share / 'updates/job.lock'
        lock.parent.mkdir(mode=0o700)
        lock.write_text('')
        lock.chmod(0o600)
        inode = lock.stat().st_ino
        fd = os.open(lock, os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            result = self.bootstrap('--version', 'v1.2.4')
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('updater job lock is busy or in use', result.stderr)
            self.assertFalse((self.prefix / 'installer-calls').exists())
            self.assertEqual(binary.read_text(), '#!/bin/sh\necho old-openwrt\n')
            self.assertEqual((share / 'release').read_text(),
                             'current v1.2.3\nprevious \nvariant full\n')
            self.assertFalse((share / 'raw-only').exists())
            self.assertEqual(lock.stat().st_ino, inode)
            requests = self.requests.read_text()
            self.assertIn('/main/tools/package-install.sh', requests)
            self.assertIn('/releases/download/v1.2.4/SHA256SUMS', requests)
        finally:
            os.close(fd)
        result = self.bootstrap('--version', 'v1.2.4')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.installer_calls(), [
            'fixture-installer --migrate --version v1.2.4 '
            '--expect-current v1.2.3 --expect-variant full'])
        self.assertEqual(lock.stat().st_ino, inode)
        self.assertFalse((share / 'raw-only').exists())

    def configure_package_kind(self, kind):
        if kind == 'apk':
            self.write_release('25.12.3')
            self.executable(self.prefix / 'usr/bin/apk', 'exit 0')
        else:
            self.write_release('24.10.5')
            self.executable(self.prefix / 'bin/opkg', 'exit 0')

    def test_managed_cli_upgrade_opkg_and_apk_full_lite_both_stages(self):
        for kind in ('opkg', 'apk'):
            for package_default in (0, 1):
                for variant in ('full', 'lite'):
                    with self.subTest(kind=kind, package_default=package_default,
                                      variant=variant):
                        self.setUp()
                        self.configure_package_kind(kind)
                        owner = 'keenproxy-lite\n' if variant == 'lite' else 'keenproxy\n'
                        binary, service, share = self.managed_state(
                            owner=owner, variant=variant)
                        old = binary.read_bytes()
                        self.package_script(package_default)
                        result = self.bootstrap('--version', 'v1.2.4')
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(self.installer_calls(), [
                            f'fixture-installer --upgrade --version v1.2.4 '
                            f'--expect-current v1.2.3 --expect-variant {variant}'])
                        self.assertEqual(binary.read_bytes(), old)
                        self.assertEqual(service.read_text(),
                                         '#!/bin/sh\n# KeenProxy OpenWrt service\nexit 0\n')
                        self.assertEqual((share / 'release').read_text(),
                                         f'current v1.2.3\nprevious \nvariant {variant}\n')
                        self.assertEqual((share / 'package-owner').read_text(), owner)
                        self.assert_no_marker()
                        requests = self.requests.read_text()
                        self.assertIn('/main/tools/package-install.sh', requests)
                        self.assertIn('/releases/download/v1.2.4/SHA256SUMS', requests)
                        for raw_asset in ('keenproxy-linux-arm64',
                                          'keenproxy-lite-linux-arm64',
                                          'keenproxy.openwrt', 'S99keenproxy', 'install.sh'):
                            self.assertNotIn('/releases/download/v1.2.4/' + raw_asset,
                                             requests)

    def test_unsupported_firmware_missing_manager_mentions_raw_only_for_fresh(self):
        self.write_release('23.05.5')
        self.release('v1.2.3')
        self.add_package_assets('v1.2.3')
        self.package_script(1)
        result = self.bootstrap('--version', 'v1.2.3')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('dependency error', result.stderr)
        self.assertIn('unsupported native OpenWrt release', result.stderr)
        self.assertIn('--raw', result.stderr)
        self.assertFalse((self.prefix / 'installer-calls').exists())


if __name__ == '__main__':
    unittest.main()

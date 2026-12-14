"""Exercise package entry points in synthetic roots, never on a router."""
import hashlib
import gzip
import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
INSTALLER = ROOT / 'tools/package-install.sh'
BOOTSTRAP = ROOT / 'tools/bootstrap.sh'


class PackageInstallTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.prefix = self.root / 'opt'
        self.platform = 'entware'
        self.installed = 'var/lib/mock-installed'
        self.binary = 'bin/keenproxy'
        self.service = 'etc/init.d/S99keenproxy'
        self.record = 'share/keenproxy/release'
        self.owner = 'share/keenproxy/package-owner'
        self.migration = 'share/keenproxy/migration-in-progress'
        self.fresh_barrier = 'share/keenproxy/package-install-in-progress'
        self.config = 'etc/keenproxy/config.yaml'
        self.arch = 'aarch64-3.10'
        self.commands = self.root / 'commands'
        self.commands.mkdir()
        self.command('pidof', 'exit 1')
        self.command('sha256sum', 'sha256sum', interpreter='python3')
        self.command('curl', 'curl', interpreter='python3')
        self.command('openssl', '''
test "$1 $2 $3" = "dgst -sha256 -verify"
test "$(cat "$4")" = 'pinned RSA key'
test "$5" = -signature
test "$(cat "$6")" = 'matching detached signature'
cmp "$7" "$FIXTURES/Packages"
''')
        self.write('etc/init.d/rc.unslung', '#!/bin/sh\nexit 0\n', executable=True)
        self.write('bin/opkg', '#!/bin/sh\n' + (Path(__file__).parent / 'opkg.stub').read_text(),
                   executable=True)
        self.firewall = '''#!/bin/sh
set -eu
case "$*" in
    *" -I FORWARD "*) touch "$KEENPROXY_PREFIX/forwarding-guard" ;;
    *" -D FORWARD "*) rm "$KEENPROXY_PREFIX/forwarding-guard" ;;
    *" -C FORWARD "*) test -f "$KEENPROXY_PREFIX/forwarding-guard" ;;
    *" -t filter -S FORWARD"*)
        if [ -f "$KEENPROXY_PREFIX/forwarding-guard" ]; then
            echo '-A FORWARD -m comment --comment keenproxy-release-guard -j DROP'
        fi ;;
    *" -C PREROUTING "*) test -f "$KEENPROXY_PREFIX/running" ;;
    *" -t mangle -S"*)
        [ "${NO_MANGLE:-}" != 1 ] || exit 1
        echo '-P PREROUTING ACCEPT'
        if [ "${UDP_JUMP:-}" = 1 ]; then
            echo '-N KEENPROXY_UDP'
            echo '-A PREROUTING -j KEENPROXY_UDP'
        fi ;;
    *) exit 99 ;;
esac
'''
        self.write('sbin/iptables', self.firewall, executable=True)
        self.write('sbin/iptables-restore', '#!/bin/sh\nexit 0\n', executable=True)
        self.fixtures = self.root / 'fixtures'
        self.fixtures.mkdir()
        self.manager_env = {}

    def write(self, name, text, executable=False):
        path = self.prefix / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        if executable:
            path.chmod(0o755)
        return path

    def command(self, name, body, interpreter='sh'):
        path = self.commands / name
        if interpreter == 'python3':
            body = (Path(__file__).parent / 'network.stub').read_text()
        else:
            body = 'set -eu\n' + body
        path.write_text(f'#!/usr/bin/env {interpreter}\n' + body)
        path.chmod(0o755)

    def run_script(self, script, *args):
        if script == INSTALLER and not script.exists():
            self.fail('package installer entry point does not exist')
        env = dict(os.environ, PATH=f'{self.commands}:{os.environ["PATH"]}',
                   KEENPROXY_PREFIX=str(self.prefix), KEENPROXY_PLATFORM=self.platform,
                   FIXTURES=str(self.fixtures), PACKAGE_ARCH=self.arch,
                   BINARY_PATH=self.binary, SERVICE_PATH=self.service, RECORD_PATH=self.record,
                   OWNER_PATH=self.owner, MIGRATION_PATH=self.migration, DB_PATH=self.installed,
                   FRESH_BARRIER=self.fresh_barrier,
                   **self.manager_env)
        return subprocess.run(['sh', '-s', '--', *args], input=script.read_text(),
                              env=env, text=True, capture_output=True, timeout=15)

    @staticmethod
    def binary_fixture(label, udp=False):
        jump = 'iptables -t mangle -A PREROUTING -j KEENPROXY_UDP\n' if udp else ''
        return (f'#!/bin/sh\n# {label}\nif [ "$1" = -dry-run ]; then\n'
                f"cat <<'EOF'\n# jumps\niptables -t nat -A PREROUTING -j KEENPROXY_DNS\n"
                f'{jump}EOF\nfi\nexit 0\n')

    def old_release(self, running=True, udp=False):
        self.write(self.binary, self.binary_fixture('original binary', udp), executable=True)
        self.write(self.service, (Path(__file__).parent / 'service.stub').read_text(),
                   executable=True)
        self.write(self.record, 'current v1.2.3\nprevious v1.2.2\nvariant full\n')
        self.write(self.config, 'user configuration\n')
        if running:
            self.write('running', 'original\n')

    def native(self, version='24.10.5'):
        self.platform = 'openwrt'
        self.arch = 'aarch64_cortex-a53'
        self.binary = 'usr/bin/keenproxy'
        self.service = 'etc/init.d/keenproxy'
        self.record = 'usr/share/keenproxy/release'
        self.owner = 'usr/share/keenproxy/package-owner'
        self.migration = 'usr/share/keenproxy/migration-in-progress'
        self.fresh_barrier = 'usr/share/keenproxy/package-install-in-progress'
        self.write('etc/openwrt_release', f"DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='{version}'\n")
        self.write('etc/opkg.conf', 'option check_signature\n')
        self.write('sbin/procd', '#!/bin/sh\nexit 0\n', executable=True)
        self.write('etc/rc.common', '#!/bin/sh\nexec sh "$@"\n', executable=True)
        self.write('usr/sbin/iptables', self.firewall, executable=True)
        self.write('usr/sbin/iptables-restore', '#!/bin/sh\nexit 0\n', executable=True)
        self.command('uci', 'exit 1')
        self.command('nft', 'exit 1')
        self.command('usign', '''
if [ "$1" = -F ]; then printf '%s\\n' 0123456789abcdef; exit 0; fi
test "$1 $2 $4 $6" = '-V -p -x -m'
test "$(cat "$3")" = 'pinned usign key'
test "$(cat "$5")" = 'matching detached signature'
cmp "$7" "$FIXTURES/Packages"
''')

    def publish(self, version='1.2.4', package='keenproxy', rejects_config=False, udp=False):
        ipk = f'{package}_{version}-1_{self.arch}.ipk'
        binary = (b'#!/bin/sh\n[ "$1" != -dry-run ] || exit 59\nexit 0\n' if rejects_config
                  else self.binary_fixture('packaged binary', udp).encode())
        (self.fixtures / 'candidate').write_bytes(binary)
        service = (Path(__file__).parent / 'service.stub').read_text().replace('original', 'package')
        if self.platform == 'openwrt':
            service = service.replace('KeenProxy Entware service', 'KeenProxy OpenWrt service')
        (self.fixtures / 'controller').write_text(service)
        variant = 'full' if package == 'keenproxy' else 'lite'
        record = f'current v{version}\nvariant {variant}\n'.encode()
        def pack(files):
            packed = io.BytesIO()
            with tarfile.open(fileobj=packed, mode='w:gz') as archive:
                for name, mode, body in files:
                    info = tarfile.TarInfo(name)
                    info.mode, info.size = mode, len(body)
                    archive.addfile(info, io.BytesIO(body))
            return packed.getvalue()
        base = 'opt/' if self.platform == 'entware' else ''
        data = pack([(f'{base}{self.binary}', 0o755, binary),
                     (f'{base}{self.service}', 0o755, service.encode()),
                     (f'{base}{self.record}', 0o644, record),
                     (f'{base}{self.owner}', 0o644, f'{package}\n'.encode())])
        payload = pack([('data.tar.gz', 0o644, data)])
        (self.fixtures / ipk).write_bytes(payload)
        digest = hashlib.sha256(payload).hexdigest()
        pkgs = (f'Package: {package}\nArchitecture: x86_64\nVersion: {version}-1\n'
                'Filename: wrong-arch.ipk\nSHA256sum: wrong-arch\n\n'
                f'Package: {package}\nArchitecture: {self.arch}\nVersion: {version}-1\n'
                f'Filename: {ipk}\nSHA256sum: {digest}\n\n')
        (self.fixtures / 'Packages').write_text(pkgs)
        (self.fixtures / 'Packages.gz').write_bytes(gzip.compress(pkgs.encode()))
        (self.fixtures / 'Packages.rsa').write_text('matching detached signature\n')
        (self.fixtures / 'Packages.sig').write_text('matching detached signature\n')
        key = b'pinned RSA key\n'
        usign = b'pinned usign key\n'
        (self.fixtures / 'keenproxy.pem').write_bytes(key)
        (self.fixtures / 'keenproxy.pub').write_bytes(usign)
        key_digest = hashlib.sha256(key).hexdigest()
        usign_digest = hashlib.sha256(usign).hexdigest()
        (self.fixtures / 'SHA256SUMS').write_text(
            f'{key_digest}  keenproxy.pem\n{usign_digest}  keenproxy.pub\n')

    def migrate(self, *args):
        return self.run_script(INSTALLER, '--migrate', '--version', 'v1.2.4',
                               '--expect-current', 'v1.2.3', '--expect-variant', 'full', *args)

    def test_bootstrap_refuses_package_ownership_for_install_and_uninstall(self):
        self.old_release()
        for owner in ('keenproxy\n', 'keenproxy-lite\n', ''):
            self.write(self.owner, owner)
            for args in (('--version', 'v1.2.4'), ('--uninstall',)):
                with self.subTest(owner=owner, args=args):
                    result = self.run_script(BOOTSTRAP, *args)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('package-managed', result.stderr)
                    self.assertEqual((self.prefix / self.record).read_text().splitlines()[0],
                                     'current v1.2.3')
                    self.assertTrue((self.prefix / 'running').exists())

    def test_fresh_entware_install_pin_and_arch_are_used(self):
        self.publish()
        result = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.prefix / self.owner).read_text(), 'keenproxy\n')
        self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.4-1\n')
        self.assertFalse((self.prefix / self.migration).exists())
        self.assertFalse((self.prefix / 'etc/opkg/keenproxy.conf').exists())

    def test_migration_protects_config_and_transfers_service(self):
        self.old_release()
        self.publish()
        self.manager_env['NO_MANGLE'] = '1'
        result = self.migrate()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.prefix / self.owner).read_text(), 'keenproxy\n')
        self.assertEqual((self.prefix / self.record).read_text(), 'current v1.2.4\nvariant full\n')
        self.assertEqual((self.prefix / self.config).read_text(), 'user configuration\n')
        self.assertEqual((self.prefix / 'running').read_text(), 'package\n')
        self.assertFalse((self.prefix / self.migration).exists())
        self.assertFalse((self.prefix / 'forwarding-guard').exists())

    def test_bad_key_or_wrong_version_never_stops_old_service(self):
        for issue in ('bad key', 'wrong version'):
            with self.subTest(issue=issue):
                self.old_release()
                self.publish(version='1.2.5' if issue == 'wrong version' else '1.2.4')
                if issue == 'bad key':
                    (self.fixtures / 'keenproxy.pem').write_text('untrusted key\n')
                result = self.migrate()
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual((self.prefix / 'running').read_text(), 'original\n')
                self.assertFalse((self.prefix / 'service-actions').exists())
                self.assertFalse((self.prefix / self.installed).exists())
                self.assertFalse((self.prefix / self.migration).exists())

    def test_failed_install_uses_manager_to_remove_and_restores_bootstrap(self):
        self.old_release()
        self.publish()
        self.manager_env['FAIL_PACKAGE_INSTALL'] = '1'
        result = self.migrate()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.prefix / 'running').read_text(), 'original\n')
        self.assertEqual((self.prefix / self.config).read_text(), 'user configuration\n')
        self.assertEqual((self.prefix / self.record).read_text().splitlines()[0], 'current v1.2.3')
        self.assertFalse((self.prefix / self.installed).exists())
        self.assertFalse((self.prefix / self.owner).exists())
        self.assertFalse((self.prefix / self.migration).exists())
        self.assertFalse((self.prefix / 'forwarding-guard').exists())

    def test_failed_manager_removal_keeps_backup_and_forwarding_guard(self):
        self.old_release()
        self.publish()
        self.manager_env.update(FAIL_PACKAGE_INSTALL='1', FAIL_PACKAGE_REMOVE='1')
        result = self.migrate()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('rollback incomplete', result.stderr)
        self.assertFalse((self.prefix / 'running').exists())
        self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.4-1\n')
        recovery = Path((self.prefix / self.migration).read_text().strip())
        self.assertEqual((recovery / 'previous' / self.record).read_text().splitlines()[0],
                         'current v1.2.3')
        self.assertEqual((recovery / 'config.backup').read_text(), 'user configuration\n')
        self.assertTrue((self.prefix / 'forwarding-guard').exists())

    def test_partial_fresh_activation_blocks_bootstrap_when_removal_fails(self):
        self.publish()
        self.manager_env.update(FAIL_NO_OWNER='1', FAIL_PACKAGE_REMOVE='1')
        result = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('rollback incomplete', result.stderr)
        self.assertTrue((self.prefix / self.installed).exists())
        self.assertTrue((self.prefix / self.binary).exists())
        self.assertFalse((self.prefix / self.owner).exists())
        self.assertTrue((self.prefix / self.fresh_barrier).is_file())
        bootstrap = self.run_script(BOOTSTRAP, '--uninstall')
        self.assertNotEqual(bootstrap.returncode, 0)
        self.assertIn('package transaction', bootstrap.stderr)
        self.assertTrue((self.prefix / self.binary).exists())

    def test_incomplete_feed_copy_is_never_registered(self):
        self.native()
        self.publish()
        self.command('cat', '''
case "${1:-}" in
    */keenproxy-package.*/feed) printf 'incomplete'; exit 28 ;;
    *) exec /bin/cat "$@" ;;
esac
''')
        result = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('cannot register', result.stderr)
        self.assertFalse((self.prefix / 'etc/opkg/keenproxy.conf').exists())
        self.assertFalse((self.prefix / 'etc/opkg/keys/0123456789abcdef').exists())
        self.assertFalse(list((self.prefix / 'etc/opkg').glob('.keenproxy-publish.*')))
        self.assertFalse((self.prefix / self.installed).exists())

    def test_native_apk_uses_configured_abi_and_verifies_activation(self):
        self.native('25.12.3')
        self.arch = 'aarch64_generic'
        self.write('etc/apk/arch', f'{self.arch}\n')
        self.write('sbin/apk', '#!/bin/sh\n' + (Path(__file__).parent / 'apk.stub').read_text(),
                   executable=True)
        self.publish()
        (self.fixtures / 'fixture.apk').write_text('signed fixture contents\n')
        self.manager_env['FAIL_NO_OWNER'] = '1'
        failed = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('was not activated', failed.stderr)
        self.assertFalse((self.prefix / self.installed).exists())
        self.assertFalse((self.prefix / self.fresh_barrier).exists())
        self.assertFalse((self.prefix / 'etc/apk/repositories.d/keenproxy.list').exists())
        self.manager_env.pop('FAIL_NO_OWNER')
        succeeded = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertEqual(succeeded.returncode, 0, succeeded.stderr)
        self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.4-r1\n')
        self.assertEqual((self.prefix / self.owner).read_text(), 'keenproxy\n')
        self.assertEqual((self.prefix / 'etc/apk/repositories.d/keenproxy.list').read_text(),
                         'https://github.com/ordo-systems/keen-proxy/releases/latest/download/'
                         'packages-aarch64_generic.adb\n')

    def test_entware_update_never_claims_success_with_lifecycle_guard_held(self):
        self.publish()
        installed = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertEqual(installed.returncode, 0, installed.stderr)
        self.write('running', 'package\n')
        self.publish(version='1.2.5')
        self.manager_env['HOLD_PACKAGE_GUARD'] = '1'
        failed = self.run_script(INSTALLER, '--version', 'v1.2.5')
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('package forwarding guard remains active', failed.stderr)
        self.assertTrue((self.prefix / 'forwarding-guard').exists())
        self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.5-1\n')
        self.assertTrue((self.prefix / self.fresh_barrier).exists())

    def test_entware_update_can_retry_after_proven_unchanged_failure(self):
        self.publish()
        installed = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertEqual(installed.returncode, 0, installed.stderr)
        binary_before = (self.prefix / self.binary).read_bytes()
        self.publish(version='1.2.5')
        self.manager_env['FAIL_BEFORE_MUTATION'] = '1'
        failed = self.run_script(INSTALLER, '--version', 'v1.2.5')
        self.assertNotEqual(failed.returncode, 0)
        self.assertEqual((self.prefix / self.binary).read_bytes(), binary_before)
        self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.4-1\n')
        self.assertEqual((self.prefix / 'running').read_text(), 'package\n')
        self.assertFalse((self.prefix / self.fresh_barrier).exists())
        self.manager_env.clear()
        retried = self.run_script(INSTALLER, '--version', 'v1.2.5')
        self.assertEqual(retried.returncode, 0, retried.stderr)
        self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.5-1\n')

    def test_entware_update_keeps_failure_barrier_if_only_payload_changed(self):
        self.publish()
        installed = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertEqual(installed.returncode, 0, installed.stderr)
        original = (self.prefix / self.binary).read_bytes()
        self.publish(version='1.2.5')
        self.manager_env['FAIL_AFTER_PAYLOAD_CHANGE'] = '1'
        failed = self.run_script(INSTALLER, '--version', 'v1.2.5')
        self.assertNotEqual(failed.returncode, 0)
        self.assertNotEqual((self.prefix / self.binary).read_bytes(), original)
        self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.4-1\n')
        self.assertTrue((self.prefix / self.fresh_barrier).is_file())

    def test_tproxy_candidate_requires_udp_even_if_chain_is_absent(self):
        self.old_release()
        self.publish(udp=True)
        failed = self.migrate()
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('did not restore routing', failed.stderr)
        self.assertFalse((self.prefix / self.installed).exists())
        self.assertEqual((self.prefix / 'running').read_text(), 'original\n')
        self.assertFalse((self.prefix / 'forwarding-guard').exists())

    def test_tproxy_migration_releases_guard_after_routing_is_restored(self):
        self.old_release(udp=True)
        self.publish(udp=True)
        self.manager_env['UDP_JUMP'] = '1'
        result = self.migrate()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.prefix / 'running').read_text(), 'package\n')
        self.assertFalse((self.prefix / 'forwarding-guard').exists())

    def test_failed_migration_retains_guard_when_old_tproxy_udp_is_missing(self):
        self.old_release(udp=True)
        self.publish()
        self.manager_env['FAIL_PACKAGE_INSTALL'] = '1'
        failed = self.migrate()
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('rollback incomplete', failed.stderr)
        self.assertFalse((self.prefix / self.installed).exists())
        self.assertTrue((self.prefix / 'forwarding-guard').exists())
        self.assertTrue((self.prefix / self.migration).is_file())

    def test_failed_migration_starts_old_service_even_when_its_plan_is_unavailable(self):
        self.old_release()
        self.write(self.binary, '#!/bin/sh\n[ "$1" != -dry-run ]\n', executable=True)
        self.publish()
        self.manager_env['FAIL_PACKAGE_INSTALL'] = '1'
        failed = self.migrate()
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('rollback incomplete', failed.stderr)
        self.assertTrue((self.prefix / 'running').exists(), 'old service was not restarted')
        self.assertEqual((self.prefix / 'running').read_text(), 'original\n')
        self.assertFalse((self.prefix / self.installed).exists())
        self.assertTrue((self.prefix / 'forwarding-guard').exists())
        self.assertTrue((self.prefix / self.migration).is_file())

    def test_fresh_install_requires_platform_iptables_restore(self):
        self.publish()
        (self.prefix / 'sbin/iptables-restore').unlink()
        failed = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('iptables-restore', failed.stderr)
        self.assertFalse((self.prefix / self.installed).exists())
        self.assertFalse((self.prefix / self.fresh_barrier).exists())

    def test_openwrt_migration_preserves_native_autostart(self):
        self.native()
        self.old_release(running=False)
        controller = self.prefix / self.service
        controller.write_text(controller.read_text().replace(
            'KeenProxy Entware service', 'KeenProxy OpenWrt service'))
        self.publish()
        self.write('enabled', '')
        self.manager_env['CHANGE_AUTOSTART'] = '1'
        result = self.migrate()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.prefix / 'enabled').exists())
        self.assertFalse((self.prefix / 'running').exists())
        self.assertEqual((self.prefix / 'etc/opkg/keenproxy.conf').read_text(),
                         'src/gz keenproxy https://github.com/ordo-systems/keen-proxy/releases/latest/download\n')

    def test_candidate_config_rejection_leaves_bootstrap_untouched(self):
        self.old_release()
        self.publish(rejects_config=True)
        result = self.migrate()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('rejected the retained configuration', result.stderr)
        self.assertFalse((self.prefix / 'service-actions').exists())
        self.assertEqual((self.prefix / 'running').read_text(), 'original\n')
        self.assertTrue((self.prefix / self.record).exists())
        self.assertFalse((self.prefix / self.installed).exists())


if __name__ == '__main__':
    unittest.main()

"""Exercise package entry points in synthetic roots, never on a router."""
import hashlib
import gzip
import io
import os
from pathlib import Path
import re
import shlex
import shutil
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
        self.write('etc/opkg.conf',
                   'dest root /\nlists_dir ext /opt/var/opkg-lists\n'
                   'arch all 100\narch aarch64-3.10 160\n')
        self.write('bin/opkg', '#!/bin/sh\n' + (Path(__file__).parent / 'opkg.stub').read_text(),
                   executable=True)
        self.firewall = '''#!/bin/sh
set -eu
case "$*" in
    '--version')
        name=${0##*/}
        if [ "${NATIVE_WRONG_TOOL_VERSION:-}" = "$name" ]; then name=unrelated; fi
        printf '%s v1.8.9 (%s)\\n' "$name" "${IPTABLES_BACKEND:-nf_tables}" ;;
    '-w -t nat -S') test "${NATIVE_NAT_FAIL:-}" != 1 ;;
    *" -I FORWARD "*)
        [ "${FAIL_GUARD_INSERT_BEFORE:-}" != "${0##*/}" ] || exit 35
        touch "$KEENPROXY_PREFIX/forwarding-guard"
        [ "${FAIL_GUARD_INSERT_AFTER:-}" != "${0##*/}" ] || exit 35
        if [ "${TERM_AFTER_GUARD_INSERT:-}" = "${0##*/}" ]; then
            parent=$(ps -o ppid= -p $$ | tr -d '[:space:]')
            kill -TERM "$parent"
        fi ;;
    *" -D FORWARD "*)
        [ "${FAIL_GUARD_DELETE:-}" != "${0##*/}" ] || exit 35
        rm "$KEENPROXY_PREFIX/forwarding-guard" ;;
    *" -C FORWARD "*)
        [ "${FAIL_GUARD_PROBE:-}" != "${0##*/}" ] || exit 35
        [ "${FAIL_GUARD_C_PROBE:-}" != "${0##*/}" ] || exit 35
        if [ -f "$KEENPROXY_PREFIX/forwarding-guard" ]; then exit 0; fi
        printf '%s: Bad rule (does a matching rule exist in that chain?).\\n' "${0##*/}" >&2
        exit 1 ;;
    *" -t filter -S FORWARD"*)
        [ "${FAIL_GUARD_PROBE:-}" != "${0##*/}" ] || exit 35
        if [ -f "$KEENPROXY_PREFIX/forwarding-guard" ]; then
            echo '-A FORWARD -m comment --comment keenproxy-release-guard -j DROP'
        fi ;;
    *" -C PREROUTING "*)
        running=$(cat "$KEENPROXY_PREFIX/running") || exit 1
        [ "${NO_PACKAGE_IPTABLES_JUMPS:-}" != 1 ] || [ "$running" != package ] ;;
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
        self.write('sbin/ip6tables',
                   self.firewall.replace('forwarding-guard', 'forwarding-guard6'),
                   executable=True)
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

    def installer_text(self, pins=None, substitute=True):
        text = INSTALLER.read_text()
        if substitute:
            # Private copies pin each disposable fixture key, never the tracked script.
            for variable, key in (('trusted_pub_sha256', 'keenproxy.pub'),
                                  ('trusted_pem_sha256', 'keenproxy.pem')):
                key_path = self.fixtures / key
                digest = (hashlib.sha256(key_path.read_bytes()).hexdigest()
                          if key_path.exists() else '0' * 64)
                if pins and variable in pins:
                    digest = pins[variable]
                text, count = re.subn(rf'^{variable}=.*$', f'{variable}={digest}',
                                      text, count=1, flags=re.M)
                self.assertEqual(count, 1, f'unanchored literal {variable}')
        return text

    def enable_ipv6_forwarding(self):
        path = self.fixtures / 'ipv6-forwarding' / 'eth0' / 'forwarding'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('1\n')

    def run_script(self, script, *args, pins=None, substitute=None, extra_env=None,
                   ipv6_forwarding=False):
        if script == INSTALLER and not script.exists():
            self.fail('package installer entry point does not exist')
        if substitute is None:
            substitute = script == INSTALLER
        text = self.installer_text(pins, substitute) if script == INSTALLER else script.read_text()
        if script == INSTALLER:
            if ipv6_forwarding:
                self.enable_ipv6_forwarding()
                text = text.replace(
                    '/proc/sys/net/ipv6/conf/*/forwarding',
                    str(self.fixtures / 'ipv6-forwarding') + '/*/forwarding')
            private = self.root / 'private-package-install.sh'
            private.write_text(text)
            text = private.read_text()
        env = dict(os.environ, PATH=f'{self.commands}:{os.environ["PATH"]}',
                   KEENPROXY_PREFIX=str(self.prefix), KEENPROXY_PLATFORM=self.platform,
                   FIXTURES=str(self.fixtures), PACKAGE_ARCH=self.arch,
                   BINARY_PATH=self.binary, SERVICE_PATH=self.service, RECORD_PATH=self.record,
                   OWNER_PATH=self.owner, MIGRATION_PATH=self.migration, DB_PATH=self.installed,
                   FRESH_BARRIER=self.fresh_barrier,
                   **(extra_env or {}),
                   **self.manager_env)
        return subprocess.run(['sh', '-s', '--', *args], input=text,
                              env=env, text=True, capture_output=True, timeout=15)

    @staticmethod
    def binary_fixture(label, udp=False):
        jump = 'iptables -t mangle -A PREROUTING -j KEENPROXY_UDP\n' if udp else ''
        return (f'#!/bin/sh\n# {label}\nif [ "$1" = -dry-run ]; then\n'
                f"cat <<'EOF'\n# jumps\niptables -t nat -A PREROUTING -j KEENPROXY_DNS\n"
                f'{jump}EOF\nfi\nexit 0\n')

    @staticmethod
    def nft_binary_fixture(release):
        return f'#!/bin/sh\nrelease={release}\n' + '''
set -eu
cd "$KEENPROXY_PREFIX"
test "$#" = 3
test "$2" = -config
test "$3" = "$KEENPROXY_PREFIX/etc/keenproxy/config.yaml"
test "$(cat "$3")" = 'user configuration'
case "$1" in
    -dry-run)
        printf '# nft -f -\\nadd table inet keenproxy\\n'
        exit 0 ;;
    -check-nft|-verify-nft)
        running=$(cat running 2>/dev/null || :)
        guard=clear
        if [ -f forwarding-guard ]; then guard=held; fi
        printf '%s %s %s %s\\n' "$1" "$release" "${running:-stopped}" "$guard" >> nft-actions ;;
    *) exit 98 ;;
esac
case "$1" in
    -check-nft)
        test "$0" != "$KEENPROXY_PREFIX/$BINARY_PATH" && [ "${REJECT_NFT_CHECK:-}" != 1 ] ;;
    -verify-nft)
        test "$0" = "$KEENPROXY_PREFIX/$BINARY_PATH" &&
            test "$running" = "$release" && [ "${REJECT_NFT_VERIFY:-}" != "$release" ] ;;
esac
'''

    def old_release(self, running=True, udp=False):
        self.write(self.binary, self.binary_fixture('original binary', udp), executable=True)
        self.write(self.service, (Path(__file__).parent / 'service.stub').read_text(),
                   executable=True)
        self.write(self.record, 'current v1.2.3\nprevious v1.2.2\nvariant full\n')
        self.write(self.config, 'user configuration\n')
        if running:
            self.write('running', 'original\n')

    def native(self, version='24.10.5', *, clean=False, stock_var=False):
        self.platform = 'openwrt'
        self.arch = 'aarch64_cortex-a53'
        self.binary = 'usr/bin/keenproxy'
        self.service = 'etc/init.d/keenproxy'
        self.record = 'usr/share/keenproxy/release'
        self.owner = 'usr/share/keenproxy/package-owner'
        self.migration = 'usr/share/keenproxy/migration-in-progress'
        self.fresh_barrier = 'usr/share/keenproxy/package-install-in-progress'
        self.write('etc/openwrt_release', f"DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='{version}'\n")
        self.write('etc/opkg.conf',
                   'dest root /\ndest ram /tmp\nlists_dir ext /var/opkg-lists\n'
                   'option overlay_root /overlay\noption check_signature\n')
        if stock_var:
            (self.prefix / 'tmp').mkdir(parents=True, exist_ok=True)
            (self.prefix / 'var').symlink_to('tmp')
        self.write('sbin/procd', '#!/bin/sh\nexit 0\n', executable=True)
        self.write('etc/rc.common', '#!/bin/sh\nexec sh "$@"\n', executable=True)
        restore = '''#!/bin/sh
set -eu
case "$*" in
    '--version')
        printf '%s v1.8.9 (%s)\\n' "${0##*/}" "${RESTORE_BACKEND:-${IPTABLES_BACKEND:-nf_tables}}" ;;
    '--noflush --test') test "$(cat)" = "$(printf '*nat\\nCOMMIT\\n')" ;;
    *) exit 1 ;;
esac
'''
        stat = '''#!/bin/sh
set -eu
test "$1 $2" = '-c %u %a' && test -d "$3"
printf '0 700\\n'
'''
        shutil.copyfile(Path(__file__).parent / 'native-prereqs.stub', self.fixtures / 'prereqs.stub')
        (self.fixtures / 'iptables').write_text(self.firewall)
        (self.fixtures / 'ip6tables').write_text(self.firewall.replace(
            'forwarding-guard', 'forwarding-guard6'))
        (self.fixtures / 'restore').write_text(restore)
        (self.fixtures / 'stat').write_text(stat)
        (self.prefix / 'usr/bin').mkdir(parents=True, exist_ok=True)
        (self.prefix / 'usr/sbin').mkdir(parents=True, exist_ok=True)
        self.write('native-installed', '' if clean else
                   'coreutils-stat\nkmod-ipt-nat-extra\nkmod-nft-nat\niptables-nft\nip6tables-nft\n')
        if not clean:
            self.write('usr/bin/stat', stat, executable=True)
            for name in ('iptables', 'ip6tables'):
                self.write(f'usr/sbin/{name}', (self.fixtures / name).read_text(), executable=True)
                self.write(f'usr/sbin/{name}-restore', restore, executable=True)
        self.command('uci', 'exit 1')
        self.command('nft', 'exit 1')
        self.command('usign', '''
if [ "$1" = -F ]; then printf '%s\\n' 0123456789abcdef; exit 0; fi
test "$1 $2 $4 $6" = '-V -p -x -m'
test "$(cat "$3")" = 'pinned usign key'
test "$(cat "$5")" = 'matching detached signature'
cmp "$7" "$FIXTURES/Packages"
''')

    def native_apk(self, *, clean=False):
        self.native('25.12.3', clean=clean)
        self.arch = 'aarch64_generic'
        self.write('etc/apk/arch', f'{self.arch}\n')
        self.write('sbin/apk', '#!/bin/sh\n' + (Path(__file__).parent / 'apk.stub').read_text(),
                   executable=True)
        self.publish()
        (self.fixtures / 'fixture.apk').write_text('signed fixture contents\n')

    def native_bootstrap(self, *, nftables=False):
        self.old_release()
        if nftables:
            self.write(self.binary, self.nft_binary_fixture('original'), executable=True)
        controller = self.prefix / self.service
        controller.write_text(controller.read_text().replace(
            'KeenProxy Entware service', 'KeenProxy OpenWrt service'))

    def manager_actions(self):
        return (self.prefix / 'manager-actions').read_text().splitlines()

    def publish(self, version='1.2.4', package='keenproxy', rejects_config=False, udp=False,
                *, arch=None, nftables=False):
        arch = arch or self.arch
        ipk = f'{package}_{version}-1_{arch}.ipk'
        label = 'packaged lite binary' if package == 'keenproxy-lite' else 'packaged binary'
        binary = (b'#!/bin/sh\n[ "$1" != -dry-run ] || exit 59\nexit 0\n' if rejects_config
                  else self.binary_fixture(label, udp).encode())
        if nftables:
            binary = self.nft_binary_fixture('package').encode()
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
        entry = (f'Package: {package}\nArchitecture: {arch}\nVersion: {version}-1\n'
                 f'Filename: {ipk}\nSHA256sum: {digest}\n\n')
        self.write_index(entry)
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
        (self.fixtures / 'fixture-tag').write_text(f'v{version}\n')
        (self.fixtures / 'fixture-version').write_text(f'{version}\n')
        (self.fixtures / 'fixture-package').write_text(f'{package}\n')
        (self.fixtures / 'fixture-variant').write_text(f'{variant}\n')
        return entry

    def write_index(self, *entries):
        index = ''.join(entries)
        (self.fixtures / 'Packages').write_text(index)
        (self.fixtures / 'Packages.gz').write_bytes(gzip.compress(index.encode()))

    def assert_no_ipk_preflight(self, message='signed index'):
        result = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(message, result.stderr)
        actions = self.action_lines()
        self.assertFalse(any(action.startswith((
            '--noaction ', 'install ', 'update')) for action in actions))
        self.assertFalse(any('.ipk' in action for action in actions))
        self.assertFalse((self.prefix / self.installed).exists())
        self.assertFalse((self.prefix / self.binary).exists())
        self.assertFalse((self.prefix / self.owner).exists())
        self.assertFalse(self.entware_feed_path().exists())
        self.assertFalse(self.entware_key_path().exists())
        self.assertFalse((self.prefix / self.fresh_barrier).exists())

    def migrate(self, *args, **kwargs):
        return self.run_script(INSTALLER, '--migrate', '--version', 'v1.2.4',
                               '--expect-current', 'v1.2.3', '--expect-variant', 'full',
                               *args, **kwargs)

    def upgrade(self, target, current='v1.2.4', variant='full', *args, **kwargs):
        return self.run_script(INSTALLER, '--upgrade', '--version', target,
                               '--expect-current', current, '--expect-variant', variant,
                               *args, **kwargs)

    def install_entware(self, version='1.2.4'):
        self.publish(version=version)
        result = self.run_script(INSTALLER, '--version', f'v{version}')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.write('running', 'package\n')
        return result

    def publish_native_mixed(self, version, package):
        other = 'keenproxy-lite' if package == 'keenproxy' else 'keenproxy'
        other_entry = self.publish(version=version, package=other)
        wrong_arch_entry = self.publish(version='1.2.6', package=package,
                                        arch='mips_24kc')
        wrong_arch_other = self.publish(version='1.2.6', package=other,
                                        arch='mips_24kc')
        target_entry = self.publish(version=version, package=package)
        self.write_index(target_entry, other_entry, wrong_arch_entry, wrong_arch_other)

    def install_native_opkg(self, version='1.2.4', package='keenproxy', *, mixed=False):
        self.native(stock_var=True)
        if mixed:
            self.publish_native_mixed(version, package)
        else:
            self.publish(version=version, package=package)
        args = ['--version', f'v{version}']
        if package == 'keenproxy-lite':
            args.append('--lite')
        result = self.run_script(INSTALLER, *args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def assert_opkg_by_name_actions(self, package, offset=0, preflight='--noaction'):
        actions = self.action_lines()[offset:]
        self.assertIn('update', actions)
        self.assertIn(f'{preflight} install {package}', actions)
        self.assertIn(f'install {package}', actions)
        self.assertFalse(any('.ipk' in action for action in actions), actions)
        self.assertFalse(any(action.startswith(('remove', 'upgrade'))
                             for action in actions), actions)
        self.assertEqual(actions.count('update'), 1, actions)
        update_index = actions.index('update')
        preflight_index = actions.index(f'{preflight} install {package}')
        install_index = actions.index(f'install {package}')
        self.assertLess(update_index, preflight_index)
        self.assertLess(preflight_index, install_index)
        self.assertGreaterEqual(actions[update_index:preflight_index].count('list'), 1)
        self.assertGreaterEqual(actions[preflight_index:install_index].count('list'), 1)
        return actions

    def assert_native_opkg_by_name_actions(self, package, offset=0):
        return self.assert_opkg_by_name_actions(package, offset)

    def assert_entware_actions(self, package, offset=0, preflight='--noaction'):
        return self.assert_opkg_by_name_actions(package, offset, preflight)

    def entware_cache_dir(self):
        return self.prefix / 'opt/var/opkg-lists'

    def assert_stock_opkg_config_option_rejected(self, platform, rel, action, text,
                                                 option_token, reason):
        self.setUp()
        if platform == 'openwrt':
            self.native(clean=True, stock_var=True)
        self.publish()
        path = self.prefix / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if action == 'append':
            path.write_text(path.read_text() + text)
        else:
            path.write_text(text)
        option_name = option_token.split()[-1]
        line_number = next(
            index for index, line_text in enumerate(path.read_text().splitlines(), 1)
            if line_text.split()[:2] == ['option', option_name])
        watched = {
            conf: conf.read_bytes()
            for conf in [self.prefix / 'etc/opkg.conf',
                         *sorted((self.prefix / 'etc/opkg').glob('*.conf'))]
            if conf.exists()
        }
        failed = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('integrity error:', failed.stderr)
        self.assertIn(option_token, failed.stderr)
        self.assertIn(reason, failed.stderr)
        self.assertIn(f'{path}:{line_number}', failed.stderr)
        self.assertEqual(self.action_lines(), [])
        self.assertFalse((self.prefix / 'etc/opkg/keenproxy.conf').exists())
        self.assertFalse((self.prefix / self.installed).exists())
        self.assertFalse((self.prefix / self.binary).exists())
        self.assertFalse((self.prefix / self.fresh_barrier).exists())
        self.assertFalse((self.prefix / 'var/lock/keenproxy-install.lock').exists())
        if platform == 'openwrt':
            self.assertFalse((self.prefix / 'etc/opkg/keys').exists())
            self.assertFalse((self.prefix / 'native-refreshed').exists())
        else:
            self.assertFalse(self.entware_key_path().exists())
        for conf, content in watched.items():
            self.assertEqual(conf.read_bytes(), content)

    def install_native_apk(self, version='1.2.4'):
        self.native_apk()
        self.publish(version=version)
        result = self.run_script(INSTALLER, '--version', f'v{version}')
        self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def entware_key_path(self):
        return self.prefix / 'share/keenproxy/keenproxy.pem'

    def entware_feed_path(self):
        return self.prefix / 'etc/opkg/keenproxy.conf'

    @staticmethod
    def entware_feed_text():
        return ('src/gz keenproxy https://github.com/ordo-systems/keen-proxy/'
                'releases/latest/download\n')

    def action_lines(self):
        path = self.prefix / 'manager-actions'
        return path.read_text().splitlines() if path.exists() else []

    def fail_cleanup(self, tool, *, exact=(), patterns=()):
        real = shutil.which(tool, path='/usr/bin:/bin')
        self.assertTrue(real, f'missing real {tool}')
        checks = []
        if exact:
            targets = ' '.join(shlex.quote(str(path)) for path in exact)
            checks.append('for arg do\n'
                          f'    for target in {targets}; do\n'
                          '        if [ "$arg" = "$target" ]; then exit 35; fi\n'
                          '    done\n'
                          'done')
        if patterns:
            clauses = '|'.join(patterns)
            checks.append('for arg do\n'
                          '    case "$arg" in\n'
                          f'        {clauses}) exit 35 ;;\n'
                          '    esac\n'
                          'done')
        self.command(tool, '\n'.join(checks) + f'\nexec {shlex.quote(real)} "$@"')

    def assert_cleanup_failure(self, result, fragment, path, *, recovery=None):
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn('installed via', result.stdout)
        self.assertIn('KeenProxy: cleanup failed:', result.stderr)
        self.assertIn(fragment, result.stderr)
        self.assertIn(str(path), result.stderr)
        self.assertIn('recovery directory:', result.stderr)
        if recovery is not None:
            self.assertIn(f'recovery directory: {recovery}', result.stderr)
            self.assertTrue(Path(recovery).is_dir())

    def retained_work(self, failed, marker):
        recovery = Path(marker.read_text().strip())
        self.assertIn(f'recovery directory: {recovery}', failed.stderr)
        self.assertTrue(recovery.is_dir())
        return recovery

    def evidence_lines(self):
        path = self.prefix / 'transaction-evidence'
        return [line.split() for line in path.read_text().splitlines()] if path.exists() else []

    def test_bootstrap_refuses_package_ownership_for_install_and_uninstall(self):
        self.old_release()
        for owner in ('keenproxy\n', 'keenproxy-lite\n', ''):
            self.write(self.owner, owner)
            for args in (('--raw', '--version', 'v1.2.4'), ('--uninstall',)):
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
        feed = self.entware_feed_path()
        self.assertTrue(feed.is_file() and not feed.is_symlink())
        self.assertEqual(feed.read_text(), self.entware_feed_text())
        self.assertFalse((self.prefix / 'etc/opkg/keys').exists())

    def test_entware_install_uses_shipped_arm64_abi_with_keenetic_opkg(self):
        self.manager_env['OPKG_ARCHITECTURES'] = (
            'arch all 100\narch aarch64-3.10 150\narch aarch64-3.10_kn 200')
        self.publish()
        result = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_entware_actions('keenproxy')
        self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.4-1\n')

    def test_entware_install_rejects_multiple_compatible_architecture_candidates(self):
        self.manager_env['OPKG_ARCHITECTURES'] = (
            'arch all 100\narch armv5-3.2 150\narch armv7-3.2 200')
        self.write_index(self.publish(arch='armv5-3.2'), self.publish(arch='armv7-3.2'))
        self.assert_no_ipk_preflight('ambiguous Entware opkg candidates')

    def test_entware_install_ranks_only_requested_package_version(self):
        self.manager_env['OPKG_ARCHITECTURES'] = (
            'arch armv5-3.2 150\narch armv7-3.2 200')
        self.write_index(self.publish(version='1.2.5', arch='mips-3.4'),
                         self.publish(package='keenproxy-lite', arch='armv7-3.2'),
                         self.publish(arch='armv5-3.2'))
        result = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_entware_actions('keenproxy')
        self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.4-1\n')

    def test_entware_install_requires_exact_registered_entware_abi(self):
        self.manager_env['OPKG_ARCHITECTURES'] = (
            'arch aarch64-3.10_kn 200\narch aarch64_cortex-a53 150\narch all 100')
        self.write_index(self.publish(), self.publish(arch='all'))
        self.assert_no_ipk_preflight('missing from the signed index')

    def test_entware_install_rejects_ambiguous_or_malformed_top_abi(self):
        lower = self.publish(arch='armv5-3.2')
        higher = self.publish(arch='armv7-3.2')
        normal = 'arch armv5-3.2 150\narch armv7-3.2 200'
        for case, registry, entries, message in (
                ('tie', 'arch armv5-3.2 200\narch armv7-3.2 200', [lower, higher],
                 'ambiguous Entware opkg candidates'),
                ('conflicting priorities', normal + '\narch armv7-3.2 140', [lower, higher],
                 'invalid opkg architecture declaration'),
                ('duplicate index record', normal, [lower, higher, higher],
                 'ambiguous Entware opkg candidates'),
                ('invalid basename', normal, [lower, higher.replace(
                    'keenproxy_1.2.4-1_armv7-3.2.ipk', 'other.ipk')],
                 'malformed entry in the signed index')):
            with self.subTest(case=case):
                self.manager_env['OPKG_ARCHITECTURES'] = registry
                self.write_index(*entries)
                self.assert_no_ipk_preflight(message)

    def test_entware_install_rejects_malformed_index_fields_before_fallback(self):
        self.manager_env['OPKG_ARCHITECTURES'] = 'arch armv5-3.2 150\narch armv7-3.2 200'
        lower = self.publish(arch='armv5-3.2')
        higher = self.publish(arch='armv7-3.2')
        cases = {f'duplicate {line.split(":")[0]}': higher.rstrip('\n') + f'\n{line}\n\n'
                 for line in ('Package: keenproxy-lite', 'Version: 1.2.5-1',
                              'Architecture: aarch64-3.10_kn', 'Filename: other.ipk',
                              f'SHA256sum: {"0" * 64}')}
        cases['missing Architecture'] = higher.replace('Architecture: armv7-3.2\n', '')
        cases['malformed Architecture'] = higher.replace('Architecture: armv7-3.2\n',
                                                         'Architecture: armv7-3.2:\n')
        cases['non-hex SHA256sum'] = higher.replace('SHA256sum: ',
                                                   'SHA256sum: z')
        clean_prefix = self.prefix
        for i, (case, malformed) in enumerate(cases.items()):
            with self.subTest(case=case):
                self.prefix = self.root / str(i)
                shutil.copytree(clean_prefix, self.prefix)
                self.write_index(lower, malformed)
                self.assert_no_ipk_preflight('malformed entry in the signed index')

    def test_entware_install_rejects_malformed_registration_before_fallback(self):
        self.write_index(self.publish(arch='armv5-3.2'), self.publish(arch='armv7-3.2'))
        clean_prefix = self.prefix
        base = 'arch armv5-3.2 150\narch armv7-3.2 200'
        malformed = (
            'arch armv7-3.2 200 extra',
            'arch armv7-3.2',
            'arch armv7-3.2 high',
            'arch all 100 extra',
            'arch all /tmp/x',
            'arch aarch64-3.10 160;touch',
            'arch armv7-3.2 140',
        )
        for i, extra in enumerate(malformed):
            with self.subTest(malformed=extra):
                self.prefix = self.root / str(i)
                shutil.copytree(clean_prefix, self.prefix)
                self.manager_env['OPKG_ARCHITECTURES'] = f'{base}\n{extra}'
                self.assert_no_ipk_preflight('invalid opkg architecture declaration')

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

    def test_migration_inherits_lite_variant_without_lite_flag(self):
        self.old_release()
        self.write(self.record, 'current v1.2.3\nprevious v1.2.2\nvariant lite\n')
        self.publish(package='keenproxy-lite')
        # Use the real verifier for the disposable signed Lite feed.
        (self.commands / 'openssl').unlink()
        private_key = self.root / 'fixture-private.pem'
        public_key = self.fixtures / 'keenproxy.pem'
        for args in (
                ('genrsa', '-out', private_key, '2048'),
                ('rsa', '-in', private_key, '-pubout', '-out', public_key),
                ('dgst', '-sha256', '-sign', private_key,
                 '-out', self.fixtures / 'Packages.rsa', self.fixtures / 'Packages')):
            subprocess.run(['openssl', *args], check=True, capture_output=True, timeout=15)
        digest = hashlib.sha256(public_key.read_bytes()).hexdigest()
        (self.fixtures / 'SHA256SUMS').write_text(f'{digest}  keenproxy.pem\n')

        result = self.run_script(INSTALLER, '--migrate', '--version', 'v1.2.4',
                                 '--expect-current', 'v1.2.3', '--expect-variant', 'lite')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_entware_actions('keenproxy-lite', preflight='--noaction --force-overwrite')
        self.assertEqual((self.prefix / self.owner).read_text(), 'keenproxy-lite\n')
        self.assertEqual((self.prefix / self.record).read_text(), 'current v1.2.4\nvariant lite\n')
        self.assertIn(b'# packaged lite binary\n', (self.prefix / self.binary).read_bytes())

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
                self.assertFalse(self.entware_feed_path().exists())
                self.assertFalse(self.entware_key_path().exists())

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
        self.assertFalse(self.entware_feed_path().exists())
        self.assertFalse(self.entware_key_path().exists())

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
        self.assertFalse(self.entware_feed_path().exists())
        self.assertFalse(self.entware_key_path().exists())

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
        self.native_apk()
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

    def assert_native_prerequisites_precede_preflight(self, manager, preflight):
        actions = self.manager_actions()
        refresh = actions.index('update')
        install = next(i for i, action in enumerate(actions) if action.startswith(f'{manager} coreutils-stat '))
        simulate = next(i for i, action in enumerate(actions) if action.startswith(preflight))
        self.assertLess(refresh, install)
        self.assertLess(install, simulate)
        self.assertEqual(set(actions[install].split()[1:]),
                         {'coreutils-stat', 'kmod-ipt-nat-extra', 'kmod-nft-nat',
                          'iptables-nft', 'ip6tables-nft'})
        self.assertTrue((self.prefix / 'bin/stat').exists())

    def test_native_prerequisites_install_from_stock_apk_before_fresh_preflight(self):
        self.native_apk(clean=True)
        result = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.4-r1\n')
        self.assert_native_prerequisites_precede_preflight('add', 'add --simulate ')

    def test_native_prerequisites_install_from_signed_opkg_before_migration(self):
        self.native(clean=True)
        self.native_bootstrap()
        self.publish()
        result = self.migrate()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.prefix / 'running').read_text(), 'package\n')
        self.assertEqual((self.prefix / self.config).read_text(), 'user configuration\n')
        self.assert_native_prerequisites_precede_preflight('install', '--noaction --force-overwrite install ')

    def test_native_prerequisites_stop_on_opkg_signature_diagnostic_with_zero_exit(self):
        self.native(clean=True)
        self.native_bootstrap()
        self.publish()
        self.manager_env['NATIVE_UPDATE_DIAGNOSTIC'] = 'Signature check failed.\nRemove wrong Signature file.'
        result = self.migrate()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('could not refresh OpenWrt opkg package indexes: signature verification failed', result.stderr)
        self.assertIn('update', self.manager_actions())
        self.assertFalse(any(action.startswith('install ') for action in self.manager_actions()))
        self.assertFalse((self.prefix / 'service-actions').exists())
        self.assertFalse((self.prefix / 'etc/opkg/keenproxy.conf').exists())

    def test_native_prerequisites_verify_effects_before_kp_preflight(self):
        self.native_apk(clean=True)
        self.manager_env['NATIVE_STAT_MISSING'] = '1'
        result = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('coreutils-stat', result.stderr)
        self.assertFalse(any(action.startswith('add --simulate ') for action in self.manager_actions()))
        self.assertFalse((self.prefix / self.installed).exists())
        self.assertFalse((self.prefix / 'etc/apk/repositories.d/keenproxy.list').exists())

    def test_native_prerequisites_do_not_switch_legacy_or_repair_mixed_backends(self):
        self.native()
        self.write('native-installed', 'coreutils-stat\nkmod-ipt-nat-extra\niptables-zz-legacy\nip6tables-zz-legacy\n')
        self.publish()
        self.manager_env.update(IPTABLES_BACKEND='legacy', RESTORE_BACKEND='nf_tables')
        mixed = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertNotEqual(mixed.returncode, 0)
        self.assertIn('backend', mixed.stderr)
        self.assertNotIn('update', self.manager_actions())
        self.assertFalse((self.prefix / self.installed).exists())
        self.manager_env['RESTORE_BACKEND'] = 'legacy'
        legacy = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertEqual(legacy.returncode, 0, legacy.stderr)
        self.assertIn('install kmod-nft-nat', self.manager_actions())
        self.assertFalse(any(action.startswith('install iptables-') for action in self.manager_actions()))

    def test_native_prerequisites_leave_stock_repos_untouched_on_bad_candidate_signature(self):
        self.native(clean=True)
        self.publish()
        (self.fixtures / 'Packages.sig').write_text('invalid signature\n')
        failed = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('OpenWrt index signature verification failed', failed.stderr)
        self.assertNotIn('update', self.manager_actions())
        self.assertFalse((self.prefix / 'etc/opkg/keenproxy.conf').exists())

    def test_native_opkg_stale_opposite_variant_conflict_leaves_bootstrap_untouched(self):
        self.native()
        self.native_bootstrap()
        self.publish()
        (self.fixtures / 'opkg-info-keenproxy-lite').write_text(
            'Package: keenproxy-lite\nVersion: 1.2.4-1\nConflicts: keenproxy\n'
            'Status: install prefer,user not-installed\n')
        failed = self.migrate()
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('opkg info keenproxy-lite', failed.stderr)
        self.assertIn('stale conflicting', failed.stderr)
        self.assertEqual((self.prefix / 'running').read_text(), 'original\n')
        self.assertFalse((self.prefix / 'service-actions').exists())
        self.assertFalse((self.prefix / 'etc/opkg/keenproxy.conf').exists())
        self.assertFalse((self.prefix / self.installed).exists())

    def test_native_opkg_stale_same_variant_and_available_opposite_allow_recovery(self):
        self.native(clean=True)
        self.native_bootstrap()
        self.publish()
        (self.fixtures / 'opkg-info-keenproxy').write_text(
            'Package: keenproxy\nVersion: 1.2.4-1\nConflicts: keenproxy-lite\n'
            'Status: install prefer,user not-installed\n')
        (self.fixtures / 'opkg-info-keenproxy-lite').write_text(
            'Package: keenproxy-lite\nVersion: 1.2.4-1\nConflicts: keenproxy\n'
            'Status: unknown ok not-installed\n')
        result = self.migrate()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.4-1\n')

    def test_native_opkg_full_and_lite_fresh_use_signed_feed_by_name(self):
        for package, extra, variant in (('keenproxy', (), 'full'),
                                        ('keenproxy-lite', ('--lite',), 'lite')):
            with self.subTest(package=package):
                self.setUp()
                self.native(stock_var=True)
                self.assertEqual(os.readlink(self.prefix / 'var'), 'tmp')
                self.write('etc/opkg/distfeeds.conf',
                           'src/gz base https://example.invalid/base\n')
                conf_text = (self.prefix / 'etc/opkg.conf').read_text()
                dist_text = (self.prefix / 'etc/opkg/distfeeds.conf').read_text()
                self.assertFalse((self.prefix / 'etc/opkg/keenproxy.conf').exists())
                self.assertFalse((self.prefix / 'etc/opkg/keys').exists())
                self.publish_native_mixed('1.2.4', package)
                result = self.run_script(INSTALLER, '--version', 'v1.2.4', *extra)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('installed via opkg', result.stdout)
                self.assertEqual((self.prefix / self.installed).read_text(),
                                 f'{package} 1.2.4-1\n')
                self.assertEqual((self.prefix / self.owner).read_text(), f'{package}\n')
                self.assertEqual((self.prefix / self.record).read_text(),
                                 f'current v1.2.4\nvariant {variant}\n')
                self.assertEqual((self.prefix / self.binary).read_bytes(),
                                 (self.fixtures / 'candidate').read_bytes())
                self.assertEqual((self.prefix / self.service).read_bytes(),
                                 (self.fixtures / 'controller').read_bytes())
                self.assertEqual((self.prefix / 'running').read_text(), 'package\n')
                self.assertEqual((self.prefix / 'etc/opkg/keenproxy.conf').read_text(),
                                 self.entware_feed_text())
                self.assertEqual(
                    (self.prefix / 'etc/opkg/keys/0123456789abcdef').read_text(),
                    'pinned usign key\n')
                cache = self.prefix / 'tmp/opkg-lists'
                self.assertEqual((cache / 'keenproxy').read_bytes(),
                                 (self.fixtures / 'Packages.gz').read_bytes())
                self.assertEqual((cache / 'keenproxy.sig').read_bytes(),
                                 (self.fixtures / 'Packages.sig').read_bytes())
                self.assertEqual(
                    (self.prefix / 'var/opkg-lists/keenproxy').read_bytes(),
                    (self.fixtures / 'Packages.gz').read_bytes())
                self.assertEqual((self.prefix / 'etc/opkg.conf').read_text(), conf_text)
                self.assertEqual((self.prefix / 'etc/opkg/distfeeds.conf').read_text(),
                                 dist_text)
                self.assert_native_opkg_by_name_actions(package)
                self.assertFalse(((self.prefix / self.fresh_barrier).parent / 'raw-only').exists())

    def test_native_opkg_fresh_provisions_prerequisites_then_registers_signed_feed(self):
        self.native(clean=True, stock_var=True)
        self.publish(version='1.2.4')
        self.assertFalse((self.prefix / 'etc/opkg/keenproxy.conf').exists())
        self.assertFalse((self.prefix / 'etc/opkg/keys').exists())
        self.assertFalse((self.prefix / 'usr/bin/stat').exists())
        self.assertFalse((self.prefix / 'bin/stat').exists())
        result = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertEqual(result.returncode, 0, result.stderr)
        actions = self.action_lines()
        updates = [i for i, action in enumerate(actions) if action == 'update']
        self.assertEqual(len(updates), 2, actions)
        prerequisites = actions.index(
            'install coreutils-stat kmod-ipt-nat-extra kmod-nft-nat iptables-nft ip6tables-nft')
        preflight = actions.index('--noaction install keenproxy')
        install = actions.index('install keenproxy')
        self.assertLess(updates[0], prerequisites)
        self.assertLess(prerequisites, updates[1])
        self.assertLess(updates[1], preflight)
        self.assertLess(preflight, install)
        self.assertTrue((self.prefix / 'bin/stat').exists())
        self.assertEqual((self.prefix / 'etc/opkg/keenproxy.conf').read_text(),
                         self.entware_feed_text())
        self.assertEqual((self.prefix / 'etc/opkg/keys/0123456789abcdef').read_text(),
                         'pinned usign key\n')
        self.assertEqual((self.prefix / 'tmp/opkg-lists/keenproxy').read_bytes(),
                         (self.fixtures / 'Packages.gz').read_bytes())
        self.assertEqual((self.prefix / 'var/opkg-lists/keenproxy').read_bytes(),
                         (self.fixtures / 'Packages.gz').read_bytes())
        self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.4-1\n')
        self.assertEqual((self.prefix / self.owner).read_text(), 'keenproxy\n')
        self.assertIn('installed via opkg', result.stdout)

    def test_native_opkg_accepts_stock_var_tmp_symlink(self):
        self.native(stock_var=True)
        self.publish(version='1.2.4')
        self.assertTrue((self.prefix / 'var').is_symlink())
        self.assertEqual(os.readlink(self.prefix / 'var'), 'tmp')
        result = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('installed via opkg', result.stdout)
        self.assertTrue((self.prefix / 'var').is_symlink())
        self.assertEqual((self.prefix / 'tmp/opkg-lists/keenproxy').read_bytes(),
                         (self.fixtures / 'Packages.gz').read_bytes())
        self.assertEqual((self.prefix / 'var/opkg-lists/keenproxy.sig').read_bytes(),
                         (self.fixtures / 'Packages.sig').read_bytes())
        self.assert_native_opkg_by_name_actions('keenproxy')
        self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.4-1\n')

    def test_native_opkg_rejects_unsafe_var_and_cache_symlinks(self):
        for case in ('absolute-var', 'relative-var-slip', 'absolute-tmp',
                     'tmp-symlink', 'cache-symlink', 'cache-relative-slip'):
            with self.subTest(case=case):
                self.setUp()
                outside = self.root / 'outside'
                outside.mkdir()
                self.native()
                self.publish(version='1.2.4')
                if case == 'absolute-var':
                    (self.prefix / 'var').symlink_to(str(outside))
                elif case == 'relative-var-slip':
                    (self.prefix / 'var').symlink_to('../outside')
                elif case == 'absolute-tmp':
                    (self.prefix / 'var').symlink_to('/tmp')
                elif case == 'tmp-symlink':
                    (self.prefix / 'tmp').symlink_to(str(outside))
                    (self.prefix / 'var').symlink_to('tmp')
                else:
                    (self.prefix / 'tmp').mkdir()
                    (self.prefix / 'var').symlink_to('tmp')
                    target = str(outside) if case == 'cache-symlink' else '../../outside'
                    (self.prefix / 'tmp/opkg-lists').symlink_to(target)
                failed = self.run_script(INSTALLER, '--version', 'v1.2.4')
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn('unsafe OpenWrt opkg cache path', failed.stderr)
                self.assertEqual(self.action_lines(), [])
                self.assertFalse((self.prefix / 'etc/opkg/keenproxy.conf').exists())
                self.assertFalse(
                    (self.prefix / 'etc/opkg/keys/0123456789abcdef').exists())
                self.assertFalse((self.prefix / self.installed).exists())
                self.assertFalse((self.prefix / self.binary).exists())
                self.assertFalse((self.prefix / 'native-refreshed').exists())
                self.assertFalse(
                    (self.prefix / 'var/lock/keenproxy-install.lock').exists())

    def test_native_opkg_rejects_external_opkg_conf_dir_before_update(self):
        for mode in ('fresh-prereqs', 'upgrade'):
            with self.subTest(mode=mode):
                self.setUp()
                if mode == 'fresh-prereqs':
                    self.native(clean=True, stock_var=True)
                    self.publish(version='1.2.4')
                    args = ('--version', 'v1.2.4')
                    before = len(self.action_lines())
                else:
                    self.install_native_opkg('1.2.4')
                    old_binary = (self.prefix / self.binary).read_bytes()
                    (self.prefix / self.config).write_text('user configuration\n')
                    self.publish(version='1.2.5')
                    args = ('--upgrade', '--version', 'v1.2.5',
                            '--expect-current', 'v1.2.4', '--expect-variant', 'full')
                    before = len(self.action_lines())
                external = self.root / 'external-opkg'
                external.mkdir()
                alt_conf = external / 'opkg.conf'
                alt_conf.write_text('dest root /\n')
                alt_text = alt_conf.read_text()
                self.manager_env['OPKG_CONF_DIR'] = str(external)
                failed = self.run_script(INSTALLER, *args)
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn('OPKG_CONF_DIR is not supported', failed.stderr)
                self.assertEqual(len(self.action_lines()), before)
                self.assertFalse(
                    (self.prefix / 'var/lock/keenproxy-install.lock').exists())
                self.assertFalse((self.prefix / self.fresh_barrier).exists())
                self.assertEqual(alt_conf.read_text(), alt_text)
                if mode == 'fresh-prereqs':
                    self.assertFalse((self.prefix / 'native-refreshed').exists())
                    self.assertFalse((self.prefix / 'etc/opkg/keenproxy.conf').exists())
                    self.assertFalse(
                        (self.prefix / 'etc/opkg/keys/0123456789abcdef').exists())
                    self.assertFalse((self.prefix / self.installed).exists())
                    self.assertFalse((self.prefix / self.binary).exists())
                else:
                    self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
                    self.assertEqual((self.prefix / self.installed).read_text(),
                                     'keenproxy 1.2.4-1\n')
                    self.assertEqual((self.prefix / 'running').read_text(), 'package\n')
                    self.assertEqual((self.prefix / self.config).read_text(),
                                     'user configuration\n')
                    self.assertFalse((self.prefix / 'service-actions').exists())

    def test_native_opkg_rejects_duplicate_or_alias_feed_sources_before_update(self):
        canonical_url = ('https://github.com/ordo-systems/keen-proxy/'
                         'releases/latest/download')
        canonical = f'src/gz keenproxy {canonical_url}\n'
        cases = (
            ('main duplicate canonical',
             {'etc/opkg.conf': ('append', canonical)}),
            ('main wrong-name duplicate',
             {'etc/opkg.conf': ('append',
                                'src/gz keenproxy https://example.invalid/feed\n')}),
            ('extra duplicate source name',
             {'etc/opkg/distfeeds.conf': ('write',
                                          'src/gz keenproxy https://example.invalid/feed\n')}),
            ('extra alias latest url',
             {'etc/opkg/distfeeds.conf': ('write',
                                          f'src/gz mirror {canonical_url}\n')}),
            ('extra alias tagged url',
             {'etc/opkg/customfeeds.conf': ('write',
                                            'src/gz mirror '
                                            'https://github.com/ordo-systems/keen-proxy/'
                                            'releases/download/v1.2.4\n')}),
            ('extra alias plain src',
             {'etc/opkg/customfeeds.conf': ('write',
                                            f'src mirror {canonical_url}\n')}),
            ('feed duplicate lines',
             {'etc/opkg/keenproxy.conf': ('write', canonical + canonical)}),
            ('existing feed plus alias',
             {'etc/opkg/keenproxy.conf': ('write', canonical),
              'etc/opkg/distfeeds.conf': ('write',
                                          f'src/gz mirror {canonical_url}\n')}),
        )
        watched = ('etc/opkg.conf', 'etc/opkg/distfeeds.conf',
                   'etc/opkg/customfeeds.conf', 'etc/opkg/keenproxy.conf')
        for label, files in cases:
            with self.subTest(case=label):
                self.setUp()
                self.native(clean=True, stock_var=True)
                self.publish(version='1.2.4')
                for rel, (action, text) in files.items():
                    path = self.prefix / rel
                    path.parent.mkdir(parents=True, exist_ok=True)
                    if action == 'append':
                        path.write_text(path.read_text() + text)
                    else:
                        path.write_text(text)
                saved = {rel: (self.prefix / rel).read_text()
                         for rel in watched if (self.prefix / rel).exists()}
                failed = self.run_script(INSTALLER, '--version', 'v1.2.4')
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn('require single canonical src/gz keenproxy', failed.stderr)
                self.assertEqual(self.action_lines(), [])
                self.assertFalse((self.prefix / 'native-refreshed').exists())
                self.assertFalse(
                    (self.prefix / 'etc/opkg/keys/0123456789abcdef').exists())
                self.assertFalse((self.prefix / self.installed).exists())
                self.assertFalse((self.prefix / self.binary).exists())
                self.assertFalse((self.prefix / self.fresh_barrier).exists())
                self.assertFalse(
                    (self.prefix / 'var/lock/keenproxy-install.lock').exists())
                for rel, text in saved.items():
                    self.assertEqual((self.prefix / rel).read_text(), text)
        self.setUp()
        self.install_native_opkg('1.2.4')
        old_binary = (self.prefix / self.binary).read_bytes()
        (self.prefix / self.config).write_text('user configuration\n')
        self.publish(version='1.2.5')
        distfeeds = self.prefix / 'etc/opkg/distfeeds.conf'
        distfeeds_text = f'src/gz mirror {canonical_url}\n'
        distfeeds.write_text(distfeeds_text)
        before = len(self.action_lines())
        failed = self.upgrade('v1.2.5', 'v1.2.4')
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('require single canonical src/gz keenproxy', failed.stderr)
        self.assertEqual(len(self.action_lines()), before)
        self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
        self.assertEqual((self.prefix / self.installed).read_text(),
                         'keenproxy 1.2.4-1\n')
        self.assertEqual((self.prefix / self.record).read_text(),
                         'current v1.2.4\nvariant full\n')
        self.assertEqual((self.prefix / self.config).read_text(),
                         'user configuration\n')
        self.assertEqual((self.prefix / 'running').read_text(), 'package\n')
        self.assertFalse((self.prefix / 'service-actions').exists())
        self.assertFalse((self.prefix / self.fresh_barrier).exists())
        self.assertEqual(distfeeds.read_text(), distfeeds_text)

    def test_native_opkg_rejects_foreign_existing_feed_file_before_update(self):
        canonical_line = ('src/gz keenproxy https://github.com/ordo-systems/keen-proxy/'
                          'releases/latest/download\n')
        for label, content in (
                ('empty', ''),
                ('comment', '# foreign feed\n'),
                ('unrelated source', 'src/gz other https://example.invalid/feed\n'),
                ('canonical plus extra', canonical_line + '# extra\n'),
                ('canonical plus blank', canonical_line + '\n')):
            with self.subTest(case=label):
                self.setUp()
                self.native(clean=True, stock_var=True)
                self.publish(version='1.2.4')
                feed = self.prefix / 'etc/opkg/keenproxy.conf'
                feed.parent.mkdir(parents=True, exist_ok=True)
                feed.write_text(content)
                original = feed.read_bytes()
                failed = self.run_script(INSTALLER, '--version', 'v1.2.4')
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn('existing file differs from canonical OpenWrt opkg '
                              'feed definition', failed.stderr)
                self.assertIn('require single canonical src/gz keenproxy', failed.stderr)
                self.assertEqual(self.action_lines(), [])
                self.assertFalse((self.prefix / 'native-refreshed').exists())
                self.assertFalse(
                    (self.prefix / 'etc/opkg/keys/0123456789abcdef').exists())
                self.assertFalse((self.prefix / self.installed).exists())
                self.assertFalse((self.prefix / self.binary).exists())
                self.assertFalse((self.prefix / self.fresh_barrier).exists())
                self.assertFalse(
                    (self.prefix / 'var/lock/keenproxy-install.lock').exists())
                self.assertEqual(feed.read_bytes(), original)
        self.setUp()
        self.install_native_opkg('1.2.4')
        old_binary = (self.prefix / self.binary).read_bytes()
        (self.prefix / self.config).write_text('user configuration\n')
        self.publish(version='1.2.5')
        feed = self.prefix / 'etc/opkg/keenproxy.conf'
        feed.write_text('# foreign managed feed\n')
        original = feed.read_bytes()
        before = len(self.action_lines())
        failed = self.upgrade('v1.2.5', 'v1.2.4')
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('existing file differs from canonical OpenWrt opkg '
                      'feed definition', failed.stderr)
        self.assertIn('require single canonical src/gz keenproxy', failed.stderr)
        self.assertEqual(len(self.action_lines()), before)
        self.assertEqual(feed.read_bytes(), original)
        self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
        self.assertEqual((self.prefix / self.installed).read_text(),
                         'keenproxy 1.2.4-1\n')
        self.assertEqual((self.prefix / self.record).read_text(),
                         'current v1.2.4\nvariant full\n')
        self.assertEqual((self.prefix / self.config).read_text(),
                         'user configuration\n')
        self.assertEqual((self.prefix / 'running').read_text(), 'package\n')
        self.assertFalse((self.prefix / 'service-actions').exists())
        self.assertFalse((self.prefix / self.fresh_barrier).exists())

    def test_native_opkg_rejects_alternate_signature_config_before_update(self):
        cases = (
            ('extra verify_program',
             {'etc/opkg/distfeeds.conf': ('write',
                                          'option verify_program /bin/true\n')}),
            ('extra check_signature',
             {'etc/opkg/customfeeds.conf': ('write',
                                            'option check_signature\n')}),
            ('extra signature option',
             {'etc/opkg/customfeeds.conf': ('write',
                                            'option no_check_signature\n')}),
            ('main duplicate check_signature',
             {'etc/opkg.conf': ('append', 'option check_signature\n')}),
            ('main check_signature argument',
             {'etc/opkg.conf': ('append', 'option check_signature 0\n')}),
            ('main verify_program',
             {'etc/opkg.conf': ('append',
                                'option verify_program /bin/true\n')}),
        )
        watched = ('etc/opkg.conf', 'etc/opkg/distfeeds.conf',
                   'etc/opkg/customfeeds.conf')
        for label, files in cases:
            with self.subTest(case=label):
                self.setUp()
                self.native(clean=True, stock_var=True)
                self.publish(version='1.2.4')
                for rel, (action, text) in files.items():
                    path = self.prefix / rel
                    path.parent.mkdir(parents=True, exist_ok=True)
                    if action == 'append':
                        path.write_text(path.read_text() + text)
                    else:
                        path.write_text(text)
                saved = {rel: (self.prefix / rel).read_text()
                         for rel in watched if (self.prefix / rel).exists()}
                failed = self.run_script(INSTALLER, '--version', 'v1.2.4')
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn('OpenWrt opkg signature policy must be enabled once',
                              failed.stderr)
                self.assertEqual(self.action_lines(), [])
                self.assertFalse((self.prefix / 'native-refreshed').exists())
                self.assertFalse((self.prefix / 'etc/opkg/keenproxy.conf').exists())
                self.assertFalse(
                    (self.prefix / 'etc/opkg/keys/0123456789abcdef').exists())
                self.assertFalse((self.prefix / self.installed).exists())
                self.assertFalse((self.prefix / self.binary).exists())
                self.assertFalse((self.prefix / self.fresh_barrier).exists())
                for rel, text in saved.items():
                    self.assertEqual((self.prefix / rel).read_text(), text)

    def test_native_opkg_full_and_lite_managed_upgrade_use_signed_feed(self):
        for package, extra, variant in (('keenproxy', (), 'full'),
                                        ('keenproxy-lite', ('--lite',), 'lite')):
            with self.subTest(package=package):
                self.setUp()
                self.install_native_opkg('1.2.4', package, mixed=True)
                self.assertTrue((self.prefix / 'var').is_symlink())
                self.assertEqual(os.readlink(self.prefix / 'var'), 'tmp')
                config = self.prefix / self.config
                config.write_text('user configuration\n')
                token, prefs, raw_only = self.write_retained()
                (self.prefix / 'enabled').write_text('')
                self.publish_native_mixed('1.2.5', package)
                before = len(self.action_lines())
                result = self.upgrade('v1.2.5', 'v1.2.4', variant, *extra)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual((self.prefix / self.installed).read_text(),
                                 f'{package} 1.2.5-1\n')
                self.assertEqual((self.prefix / self.owner).read_text(), f'{package}\n')
                self.assertEqual((self.prefix / self.record).read_text(),
                                 f'current v1.2.5\nvariant {variant}\n')
                self.assertEqual((self.prefix / self.binary).read_bytes(),
                                 (self.fixtures / 'candidate').read_bytes())
                self.assertEqual((self.prefix / self.service).read_bytes(),
                                 (self.fixtures / 'controller').read_bytes())
                self.assertEqual(config.read_text(), 'user configuration\n')
                self.assertEqual(token.read_text(), 'private token\n')
                self.assertEqual(prefs.read_text(), '{"enabled":false,"time":"04:00"}\n')
                self.assertEqual(raw_only.read_text(), '1\n')
                self.assertTrue((self.prefix / 'enabled').exists())
                self.assertEqual((self.prefix / 'running').read_text(), 'package\n')
                self.assertEqual((self.prefix / 'etc/opkg/keenproxy.conf').read_text(),
                                 self.entware_feed_text())
                self.assertEqual(
                    (self.prefix / 'etc/opkg/keys/0123456789abcdef').read_text(),
                    'pinned usign key\n')
                cache = self.prefix / 'var/opkg-lists'
                self.assertEqual((cache / 'keenproxy').read_bytes(),
                                 (self.fixtures / 'Packages.gz').read_bytes())
                self.assertEqual((cache / 'keenproxy.sig').read_bytes(),
                                 (self.fixtures / 'Packages.sig').read_bytes())
                self.assertFalse((self.prefix / self.fresh_barrier).exists())
                self.assertFalse((self.prefix / 'forwarding-guard').exists())
                actions = self.assert_native_opkg_by_name_actions(package, before)
                self.assertFalse(any(action.startswith(
                    ('install coreutils-stat', 'install kmod-', 'install iptables-',
                     'install ip6tables-')) for action in actions), actions)

    def test_native_opkg_keeps_newer_installed_release(self):
        for package, variant, extra in (('keenproxy', 'full', ()),
                                        ('keenproxy-lite', 'lite', ('--lite',))):
            with self.subTest(package=package):
                self.setUp()
                self.install_native_opkg('1.2.5', package)
                self.publish(version='1.2.4', package=package)
                (self.prefix / self.config).write_text('user configuration\n')
                token, prefs, raw_only = self.write_retained()
                paths = (self.installed, self.owner, self.record, self.binary,
                         self.service, self.config, 'running')
                watched = [self.prefix / path for path in paths] + [token, prefs, raw_only]
                contents = {path: path.read_bytes() for path in watched}
                before = len(self.action_lines())

                result = self.upgrade('v1.2.4', 'v1.2.5', variant, *extra)

                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('v1.2.5 is already newer than v1.2.4', result.stdout)
                self.assertEqual({path: path.read_bytes() for path in watched}, contents)
                self.assertFalse(any(action == 'update' or
                                     action.startswith(('install ', '--noaction ', 'remove '))
                                     for action in self.action_lines()[before:]))
                self.assertFalse((self.prefix / self.fresh_barrier).exists())
                self.assertFalse((self.prefix / 'service-actions').exists())

    def test_native_opkg_fresh_rejects_invalid_or_missing_feed_before_install(self):
        cases = (
            ('bad signature exit zero',
             {'OPKG_UPDATE_BAD_SIG': '1'},
             'OpenWrt opkg update reported a signature verification failure'),
            ('missing index',
             {'OPKG_UPDATE_MISSING_INDEX': '1',
              'OPKG_UPDATE_DIAGNOSTIC': 'opkg_download: Failed to download Packages.gz'},
             'OpenWrt opkg update failed (exit 1)'),
            ('missing signature',
             {'OPKG_UPDATE_MISSING_SIG': '1'},
             'OpenWrt opkg update failed (exit 1)'),
            ('missing cache after exit zero',
             {'OPKG_UPDATE_NO_WRITE': '1'},
             'OpenWrt KeenProxy cached index or signature is missing'),
            ('stale cache after exit zero',
             {'OPKG_UPDATE_NO_WRITE': '1', 'PRESEED_STALE_CACHE': '1'},
             'OpenWrt KeenProxy cached index is stale'),
            ('duplicate feed candidate',
             {'OPKG_DUPLICATE_FEED': '1'},
             'ambiguous OpenWrt opkg candidates for keenproxy'),
            ('wrong candidate version',
             {'OPKG_LIST_OVERRIDE': 'keenproxy - 1.2.6-1 - fixture package'},
             'candidate version does not match expected'),
        )
        for label, raw_env, message in cases:
            with self.subTest(case=label):
                self.setUp()
                self.native(stock_var=True)
                self.publish(version='1.2.4')
                conf_text = (self.prefix / 'etc/opkg.conf').read_text()
                competitor_text = 'src/gz competitor https://example.invalid/feed\n'
                if label == 'duplicate feed candidate':
                    self.write('etc/opkg/competitor.conf', competitor_text)
                env = dict(raw_env)
                if env.pop('PRESEED_STALE_CACHE', None) == '1':
                    cache = self.prefix / 'tmp/opkg-lists'
                    cache.mkdir(parents=True, exist_ok=True)
                    (cache / 'keenproxy').write_bytes(b'stale cached index\n')
                    (cache / 'keenproxy.sig').write_bytes(b'stale cached signature\n')
                self.manager_env.update(env)
                failed = self.run_script(INSTALLER, '--version', 'v1.2.4')
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn(message, failed.stderr)
                if message == 'OpenWrt KeenProxy cached index is stale':
                    self.assertIn(
                        'signed Latest must match requested/expected version v1.2.4',
                        failed.stderr)
                if 'OPKG_UPDATE_DIAGNOSTIC' in env:
                    self.assertIn('Failed to download Packages.gz', failed.stderr)
                if env.get('OPKG_UPDATE_BAD_SIG') == '1':
                    self.assertIn('Remove wrong Signature file', failed.stderr)
                actions = self.action_lines()
                self.assertIn('update', actions)
                self.assertFalse(any(action.startswith(('install ', '--noaction '))
                                     for action in actions), actions)
                self.assertFalse(any('.ipk' in action for action in actions), actions)
                self.assertFalse((self.prefix / 'etc/opkg/keenproxy.conf').exists())
                self.assertFalse(
                    (self.prefix / 'etc/opkg/keys/0123456789abcdef').exists())
                self.assertFalse((self.prefix / self.installed).exists())
                self.assertFalse((self.prefix / self.binary).exists())
                self.assertFalse((self.prefix / self.service).exists())
                self.assertFalse((self.prefix / self.owner).exists())
                self.assertFalse((self.prefix / self.record).exists())
                self.assertFalse((self.prefix / 'running').exists())
                self.assertFalse((self.prefix / self.fresh_barrier).exists())
                self.assertFalse(
                    (self.prefix / 'var/lock/keenproxy-install.lock').exists())
                self.assertFalse(((self.prefix / self.fresh_barrier).parent / 'raw-only').exists())
                self.assertEqual((self.prefix / 'etc/opkg.conf').read_text(), conf_text)
                if label == 'duplicate feed candidate':
                    self.assertEqual(
                        (self.prefix / 'etc/opkg/competitor.conf').read_text(),
                        competitor_text)
                self.assertEqual(
                    list((self.prefix / self.fresh_barrier).parent.glob(
                        'keenproxy-package.*')), [])

    def test_native_opkg_upgrade_rejects_stale_wrong_tag_or_invalid_cache_before_install(self):
        for case, message in (
                ('no-write-stale-index', 'OpenWrt KeenProxy cached index is stale'),
                ('wrong-tag-index', 'OpenWrt KeenProxy cached index is stale'),
                ('wrong-tag-signature', 'OpenWrt KeenProxy cached signature differs'),
                ('wrong-version', 'candidate version does not match expected'),
                ('duplicate-feed', 'ambiguous OpenWrt opkg candidates for keenproxy')):
            with self.subTest(case=case):
                self.setUp()
                self.install_native_opkg('1.2.4')
                config = self.prefix / self.config
                config.write_text('user configuration\n')
                old_binary = (self.prefix / self.binary).read_bytes()
                old_cache_gz = (self.fixtures / 'Packages.gz').read_bytes()
                self.publish(version='1.2.5')
                stale_gz = self.root / 'old-tag-Packages.gz'
                stale_gz.write_bytes(old_cache_gz)
                wrong_sig = self.root / 'wrong-tag.sig'
                wrong_sig.write_bytes(b'wrong tag signature\n')
                env = {}
                competitor_text = 'src/gz competitor https://example.invalid/feed\n'
                if case == 'no-write-stale-index':
                    env['OPKG_UPDATE_NO_WRITE'] = '1'
                elif case == 'wrong-tag-index':
                    env['OPKG_UPDATE_INDEX_SOURCE'] = str(stale_gz)
                elif case == 'wrong-tag-signature':
                    env['OPKG_UPDATE_SIG_SOURCE'] = str(wrong_sig)
                elif case == 'wrong-version':
                    env['OPKG_LIST_OVERRIDE'] = 'keenproxy - 1.2.6-1 - fixture package'
                else:
                    env['OPKG_DUPLICATE_FEED'] = '1'
                    self.write('etc/opkg/competitor.conf', competitor_text)
                self.manager_env.update(env)
                before = len(self.action_lines())
                failed = self.upgrade('v1.2.5', 'v1.2.4')
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn(message, failed.stderr)
                if case in ('no-write-stale-index', 'wrong-tag-index',
                            'wrong-tag-signature'):
                    self.assertIn(
                        'signed Latest must match requested/expected version v1.2.5',
                        failed.stderr)
                new_actions = self.action_lines()[before:]
                self.assertIn('update', new_actions)
                self.assertFalse(any(action.startswith(('install ', '--noaction '))
                                     for action in new_actions), new_actions)
                self.assertFalse(any('.ipk' in action for action in new_actions))
                self.assertEqual((self.prefix / self.installed).read_text(),
                                 'keenproxy 1.2.4-1\n')
                self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
                self.assertEqual((self.prefix / self.record).read_text(),
                                 'current v1.2.4\nvariant full\n')
                self.assertEqual(config.read_text(), 'user configuration\n')
                self.assertEqual((self.prefix / 'running').read_text(), 'package\n')
                self.assertFalse((self.prefix / 'service-actions').exists())
                self.assertFalse((self.prefix / self.fresh_barrier).exists())
                self.assertFalse((self.prefix / 'forwarding-guard').exists())
                self.assertFalse(((self.prefix / self.fresh_barrier).parent / 'raw-only').exists())
                self.assertTrue((self.prefix / 'etc/opkg/keenproxy.conf').is_file())
                self.assertTrue(
                    (self.prefix / 'etc/opkg/keys/0123456789abcdef').is_file())
                if case == 'duplicate-feed':
                    self.assertEqual(
                        (self.prefix / 'etc/opkg/competitor.conf').read_text(),
                        competitor_text)

    def test_native_opkg_rechecks_cached_index_and_candidate_before_install(self):
        for sabotage, message in (
                ('duplicate', 'ambiguous OpenWrt opkg candidates for keenproxy'),
                ('stale', 'OpenWrt KeenProxy cached index is stale'),
                ('missing-sig', 'OpenWrt KeenProxy cached index or signature is missing')):
            with self.subTest(sabotage=sabotage):
                self.setUp()
                self.install_native_opkg('1.2.4')
                old_binary = (self.prefix / self.binary).read_bytes()
                self.publish(version='1.2.5')
                competitor_text = 'src/gz competitor https://example.invalid/feed\n'
                if sabotage == 'duplicate':
                    self.write('etc/opkg/competitor.conf', competitor_text)
                self.manager_env['OPKG_PREFLIGHT_SABOTAGE'] = sabotage
                before = len(self.action_lines())
                failed = self.upgrade('v1.2.5', 'v1.2.4')
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn(message, failed.stderr)
                new_actions = self.action_lines()[before:]
                self.assertIn('--noaction install keenproxy', new_actions)
                self.assertNotIn('install keenproxy', new_actions)
                self.assertFalse(any(action.startswith('install ')
                                     for action in new_actions), new_actions)
                self.assertFalse(any('.ipk' in action for action in new_actions))
                if sabotage == 'duplicate':
                    after_preflight = new_actions[
                        new_actions.index('--noaction install keenproxy') + 1:]
                    self.assertIn('list', after_preflight)
                self.assertEqual((self.prefix / self.installed).read_text(),
                                 'keenproxy 1.2.4-1\n')
                self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
                self.assertEqual((self.prefix / 'running').read_text(), 'package\n')
                self.assertFalse((self.prefix / 'service-actions').exists())
                self.assertFalse((self.prefix / self.fresh_barrier).exists())
                self.assertFalse(((self.prefix / self.fresh_barrier).parent / 'raw-only').exists())
                if sabotage == 'duplicate':
                    self.assertEqual(
                        (self.prefix / 'etc/opkg/competitor.conf').read_text(),
                        competitor_text)

    def test_native_opkg_rejects_wrong_installed_version_without_raw_fallback(self):
        self.native(stock_var=True)
        self.publish(version='1.2.4')
        self.manager_env['OPKG_INSTALL_WRONG_VERSION'] = '1'
        failed = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('requested package was not activated', failed.stderr)
        self.assertIn('install keenproxy', self.action_lines())
        self.assertNotIn('installed via opkg', failed.stdout)
        for path in (self.installed, self.binary, self.service, self.owner,
                     self.record, self.config, 'running',
                     'etc/opkg/keenproxy.conf', 'etc/opkg/keys/0123456789abcdef',
                     self.fresh_barrier, 'var/lock/keenproxy-install.lock'):
            self.assertFalse((self.prefix / path).exists(), path)
        self.assertFalse(((self.prefix / self.fresh_barrier).parent / 'raw-only').exists())

    def test_native_opkg_managed_wrong_installed_version_preserves_recovery(self):
        self.install_native_opkg('1.2.4')
        self.publish(version='1.2.5')
        self.manager_env['OPKG_INSTALL_WRONG_VERSION'] = '1'
        failed = self.upgrade('v1.2.5', 'v1.2.4')
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('requested package was not activated', failed.stderr)
        self.assertIn('rollback incomplete', failed.stderr)
        self.assertNotIn('installed via opkg', failed.stdout)
        marker = self.prefix / self.fresh_barrier
        self.assertTrue(marker.is_file())
        work = Path(marker.read_text().strip())
        self.assertTrue(work.is_dir())
        self.assertEqual(work.parent, marker.parent)
        self.assertTrue((work / 'installer.pid').is_file())
        self.assertIn(f'recovery directory: {work}', failed.stderr)
        self.assertFalse((marker.parent / 'raw-only').exists())
        self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.5-2\n')

    def test_native_opkg_uses_configured_cache_path_and_rejects_unsupported_config(self):
        self.native(stock_var=True)
        self.write('etc/opkg.conf',
                   'dest root /\ndest ram /tmp\n'
                   'lists_dir ext /var/custom-opkg-lists\n'
                   'option overlay_root /overlay\noption check_signature\n')
        self.publish(version='1.2.4')
        result = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertEqual(result.returncode, 0, result.stderr)
        cache = self.prefix / 'tmp/custom-opkg-lists'
        self.assertEqual((cache / 'keenproxy').read_bytes(),
                         (self.fixtures / 'Packages.gz').read_bytes())
        self.assertEqual((cache / 'keenproxy.sig').read_bytes(),
                         (self.fixtures / 'Packages.sig').read_bytes())
        self.assertFalse((self.prefix / 'var/opkg-lists').exists())
        self.assert_native_opkg_by_name_actions('keenproxy')

        for label, opkg_conf, distfeeds, message in (
                ('missing lists_dir',
                 'dest root /\noption check_signature\n',
                 None,
                 'unsupported OpenWrt opkg lists_dir configuration'),
                ('duplicate lists_dir',
                 'dest root /\nlists_dir ext /var/opkg-lists\n'
                 'lists_dir ext /var/other\noption check_signature\n',
                 None,
                 'unsupported OpenWrt opkg lists_dir configuration'),
                ('relative lists_dir',
                 'dest root /\nlists_dir ext var/opkg-lists\noption check_signature\n',
                 None,
                 'unsupported OpenWrt opkg lists_dir configuration'),
                ('traversal lists_dir',
                 'dest root /\nlists_dir ext /var/../var/opkg-lists\n'
                 'option check_signature\n',
                 None,
                 'unsupported OpenWrt opkg lists_dir configuration'),
                ('lists_dir in feed config',
                 'dest root /\nlists_dir ext /var/opkg-lists\noption check_signature\n',
                 'src/gz base https://example.invalid/base\n'
                 'lists_dir ext /var/opkg-lists\n',
                 'configure it only in /etc/opkg.conf')):
            with self.subTest(case=label):
                self.setUp()
                self.native(stock_var=True)
                self.write('etc/opkg.conf', opkg_conf)
                if distfeeds is not None:
                    self.write('etc/opkg/distfeeds.conf', distfeeds)
                self.publish(version='1.2.4')
                before_conf = (self.prefix / 'etc/opkg.conf').read_text()
                failed = self.run_script(INSTALLER, '--version', 'v1.2.4')
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn(message, failed.stderr)
                self.assertFalse(any(action.startswith(('install ', '--noaction '))
                                     for action in self.action_lines()))
                self.assertFalse((self.prefix / 'etc/opkg/keenproxy.conf').exists())
                self.assertFalse(
                    (self.prefix / 'etc/opkg/keys/0123456789abcdef').exists())
                self.assertFalse((self.prefix / self.installed).exists())
                self.assertFalse((self.prefix / self.binary).exists())
                self.assertFalse(((self.prefix / self.fresh_barrier).parent / 'raw-only').exists())
                self.assertEqual((self.prefix / 'etc/opkg.conf').read_text(), before_conf)
                if distfeeds is not None:
                    self.assertEqual((self.prefix / 'etc/opkg/distfeeds.conf').read_text(),
                                     distfeeds)

    def test_entware_opkg_stale_opposite_variant_blocks_but_same_variant_can_recover(self):
        self.old_release()
        self.publish()
        opposite = self.fixtures / 'opkg-info-keenproxy-lite'
        opposite.write_text('Package: keenproxy-lite\nVersion: 1.2.4-1\nConflicts: keenproxy\n'
                            'Status: install prefer,user not-installed\n')
        failed = self.migrate()
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('opkg info keenproxy-lite', failed.stderr)
        self.assertEqual((self.prefix / 'running').read_text(), 'original\n')
        self.assertFalse((self.prefix / 'service-actions').exists())
        self.assertFalse((self.prefix / self.installed).exists())
        self.assertNotIn('update', self.action_lines())
        opposite.unlink()
        (self.fixtures / 'opkg-info-keenproxy').write_text(
            'Package: keenproxy\nVersion: 1.2.4-1\nConflicts: keenproxy-lite\n'
            'Status: install prefer,user not-installed\n')
        result = self.migrate()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.4-1\n')
        self.assert_entware_actions('keenproxy', preflight='--noaction --force-overwrite')

    def test_native_hunter_awk_failure_is_not_an_absent_opkg_conflict(self):
        self.native(clean=True)
        self.native_bootstrap()
        self.publish()
        self.command('awk', '''
if [ "$1 ${2:-} ${3:-} ${4:-}" = '-v name=keenproxy-lite -v requested=keenproxy' ]; then exit 34; fi
exec /usr/bin/awk "$@"
''')
        failed = self.migrate()
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('cannot parse opkg info', failed.stderr)
        self.assertNotIn('update', self.manager_actions())
        self.assertFalse((self.prefix / 'service-actions').exists())

    def test_native_hunter_failed_apk_query_is_not_an_absent_package(self):
        self.native_apk(clean=True)
        self.manager_env['NATIVE_QUERY_FAIL'] = 'coreutils-stat'
        failed = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('could not query OpenWrt APK packages', failed.stderr)
        self.assertNotIn('update', self.manager_actions())
        self.assertFalse((self.prefix / self.installed).exists())

    def test_native_hunter_unrelated_version_cannot_identify_backend(self):
        self.native()
        self.native_bootstrap()
        self.publish()
        self.manager_env['NATIVE_WRONG_TOOL_VERSION'] = 'ip6tables'
        failed = self.migrate()
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('ip6tables backend', failed.stderr)
        self.assertNotIn('update', self.manager_actions())
        self.assertFalse((self.prefix / 'service-actions').exists())

    def test_native_hunter_signature_diagnostic_does_not_depend_on_grep(self):
        self.native(clean=True)
        self.publish()
        self.manager_env['NATIVE_UPDATE_DIAGNOSTIC'] = 'Remove wrong Signature file.'
        self.command('grep', '''
if [ "$1" = -Fiq ]; then exit 2; fi
exec /usr/bin/grep "$@"
''')
        failed = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('could not refresh OpenWrt opkg package indexes: signature verification failed', failed.stderr)
        self.assertFalse(any(action.startswith('install ') for action in self.manager_actions()))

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

    def test_completed_migration_keeps_recovery_evidence_on_guard_delete_failure(self):
        self.native()
        self.native_bootstrap()
        old_binary = (self.prefix / self.binary).read_bytes()
        self.publish()
        ipv6 = any(control.read_text().strip() == '1'
                   for control in Path('/proc/sys/net/ipv6/conf').glob('*/forwarding')
                   if os.access(control, os.R_OK))
        # Where IPv6 forwarding is enabled, model partial release: IPv4 removal succeeds.
        self.manager_env['FAIL_GUARD_DELETE'] = 'ip6tables' if ipv6 else 'iptables'
        failed = self.migrate()
        self.assertEqual(failed.returncode, 1, failed.stderr)
        self.assertIn('package installed, but could not release the forwarding guard', failed.stderr)
        self.assertNotIn('rollback incomplete', failed.stderr)
        self.assertEqual((self.prefix / 'running').read_text(), 'package\n')
        self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.4-1\n')
        self.assertEqual((self.prefix / self.owner).read_text(), 'keenproxy\n')
        self.assertEqual((self.prefix / self.binary).read_bytes(), (self.fixtures / 'candidate').read_bytes())
        self.assertEqual((self.prefix / 'etc/opkg/keenproxy.conf').read_text(),
                         'src/gz keenproxy https://github.com/ordo-systems/keen-proxy/releases/latest/download\n')
        self.assertEqual((self.prefix / 'etc/opkg/keys/0123456789abcdef').read_text(), 'pinned usign key\n')
        self.assertEqual((self.prefix / 'forwarding-guard').exists(), not ipv6)
        self.assertEqual((self.prefix / 'forwarding-guard6').exists(), ipv6)
        self.assertFalse((self.prefix / 'var/lock/keenproxy-install.lock').exists())
        self.assertFalse((self.prefix / 'var/run/keenproxy/action.lock').exists())
        marker = self.prefix / self.migration
        self.assertTrue(marker.is_file(), 'an active forwarding guard needs a pending migration marker')
        recovery = Path(marker.read_text().strip())
        self.assertEqual(recovery.parent, marker.parent)
        self.assertEqual((recovery / 'previous' / self.binary).read_bytes(), old_binary)
        self.assertEqual((recovery / 'config.backup').read_text(), 'user configuration\n')
        self.assertIn(f'recovery directory: {recovery}', failed.stderr)

    def test_native_nft_migration_checks_candidate_and_verifies_installed_binary(self):
        self.native()
        self.native_bootstrap()
        self.publish(nftables=True)
        self.manager_env['NO_PACKAGE_IPTABLES_JUMPS'] = '1'
        self.command('sleep', 'exit 0')
        result = self.migrate()
        self.assertEqual(result.returncode, 0, result.stderr)
        actions = (self.prefix / 'nft-actions').read_text().splitlines()
        self.assertEqual(actions[0], '-check-nft package original clear')
        self.assertIn('-check-nft package stopped held', actions)
        self.assertEqual(actions[-1], '-verify-nft package package held')
        self.assertEqual((self.prefix / 'running').read_text(), 'package\n')
        self.assertFalse((self.prefix / 'forwarding-guard').exists())

    def test_native_nft_migration_failed_check_leaves_running_service_untouched(self):
        self.native()
        self.native_bootstrap()
        self.publish(nftables=True)
        self.manager_env['REJECT_NFT_CHECK'] = '1'
        failed = self.migrate()
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('nftables preflight failed', failed.stderr)
        self.assertEqual((self.prefix / 'nft-actions').read_text(), '-check-nft package original clear\n')
        self.assertEqual((self.prefix / 'running').read_text(), 'original\n')
        self.assertFalse((self.prefix / 'service-actions').exists())
        self.assertFalse((self.prefix / self.installed).exists())
        self.assertFalse((self.prefix / self.migration).exists())

    def test_native_nft_migration_verifies_restored_binary_after_candidate_failure(self):
        self.native()
        self.native_bootstrap(nftables=True)
        self.publish(nftables=True)
        self.manager_env['REJECT_NFT_VERIFY'] = 'package'
        self.command('sleep', 'exit 0')
        failed = self.migrate()
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('package service did not restore routing', failed.stderr)
        self.assertNotIn('rollback incomplete', failed.stderr)
        actions = (self.prefix / 'nft-actions').read_text().splitlines()
        self.assertIn('-verify-nft package package held', actions)
        self.assertEqual(actions[-1], '-verify-nft original original held')
        self.assertEqual((self.prefix / 'running').read_text(), 'original\n')
        self.assertFalse((self.prefix / self.installed).exists())
        self.assertFalse((self.prefix / 'forwarding-guard').exists())
        self.assertFalse((self.prefix / self.migration).exists())

    def test_native_nft_rollback_does_not_clear_guard_on_stale_iptables_jumps(self):
        self.native()
        self.native_bootstrap(nftables=True)
        self.publish()
        self.manager_env.update(FAIL_PACKAGE_INSTALL='1', REJECT_NFT_VERIFY='original')
        self.command('sleep', 'exit 0')
        failed = self.migrate()
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('rollback incomplete', failed.stderr)
        self.assertEqual((self.prefix / 'running').read_text(), 'original\n')
        self.assertIn('-verify-nft original original held', (self.prefix / 'nft-actions').read_text())
        self.assertFalse((self.prefix / self.installed).exists())
        self.assertTrue((self.prefix / 'forwarding-guard').exists())
        self.assertTrue((self.prefix / self.migration).is_file())

    def test_native_nft_plan_is_rejected_on_entware_before_stopping(self):
        self.old_release()
        self.publish(nftables=True)
        old_binary = (self.prefix / self.binary).read_bytes()
        old_service = (self.prefix / self.service).read_bytes()
        old_record = (self.prefix / self.record).read_bytes()
        failed = self.migrate()
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('native nftables requires OpenWrt firewall4', failed.stderr)
        self.assertNotIn('rollback incomplete', failed.stderr)
        self.assertEqual((self.prefix / 'running').read_text(), 'original\n')
        self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
        self.assertEqual((self.prefix / self.service).read_bytes(), old_service)
        self.assertEqual((self.prefix / self.record).read_bytes(), old_record)
        self.assertFalse((self.prefix / 'nft-actions').exists())
        self.assertFalse((self.prefix / 'service-actions').exists())
        actions = self.action_lines()
        self.assertNotIn('install keenproxy', actions)
        self.assertFalse(any('.ipk' in action for action in actions))
        self.assertFalse((self.prefix / self.installed).exists())
        self.assertFalse((self.prefix / self.owner).exists())
        self.assertFalse((self.prefix / 'forwarding-guard').exists())
        self.assertFalse((self.prefix / self.migration).exists())
        self.assertFalse(self.entware_feed_path().exists())
        self.assertFalse(self.entware_key_path().exists())

    def test_candidate_config_rejection_leaves_bootstrap_untouched(self):
        self.old_release()
        self.publish(rejects_config=True)
        old_binary = (self.prefix / self.binary).read_bytes()
        old_service = (self.prefix / self.service).read_bytes()
        old_record = (self.prefix / self.record).read_bytes()
        result = self.migrate()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('rejected the retained configuration', result.stderr)
        self.assertNotIn('rollback incomplete', result.stderr)
        self.assertEqual((self.prefix / 'running').read_text(), 'original\n')
        self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
        self.assertEqual((self.prefix / self.service).read_bytes(), old_service)
        self.assertEqual((self.prefix / self.record).read_bytes(), old_record)
        self.assertEqual((self.prefix / self.config).read_text(), 'user configuration\n')
        self.assertFalse((self.prefix / 'service-actions').exists())
        actions = self.action_lines()
        self.assertNotIn('install keenproxy', actions)
        self.assertFalse(any('.ipk' in action for action in actions))
        self.assertTrue((self.prefix / self.record).exists())
        self.assertFalse((self.prefix / self.installed).exists())
        self.assertFalse((self.prefix / self.owner).exists())
        self.assertFalse((self.prefix / 'forwarding-guard').exists())
        self.assertFalse((self.prefix / self.migration).exists())
        self.assertFalse(self.entware_feed_path().exists())
        self.assertFalse(self.entware_key_path().exists())

    def retained_fixture(self):
        prefs = ('var/lib/keenproxy/updates/preferences.json' if self.platform == 'entware'
                 else 'usr/share/keenproxy/updates/preferences.json')
        return (self.prefix / 'etc/keenproxy/token',
                self.prefix / prefs,
                (self.prefix / self.fresh_barrier).parent / 'raw-only')

    def write_retained(self, token='private token\n',
                       prefs='{"enabled":false,"time":"04:00"}\n', raw_only='1\n'):
        token_path, prefs_path, raw_path = self.retained_fixture()
        for path, text in ((token_path, token), (prefs_path, prefs), (raw_path, raw_only)):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        return token_path, prefs_path, raw_path

    def test_confirmed_key_pins_are_anchored_literals(self):
        lines = INSTALLER.read_text().splitlines()
        self.assertIn(
            'trusted_pub_sha256=3ea052e221b9b94826c8f0892a49dadf619bea43ace930547ba8dfbc7acfd255',
            lines)
        self.assertIn(
            'trusted_pem_sha256=24983685ff1a37d733938751614b136896487f485acc52a13f4f0c87a7f8cdb3',
            lines)
        for variable in ('trusted_pub_sha256', 'trusted_pem_sha256'):
            matching = [line for line in lines if line.startswith(f'{variable}=')]
            self.assertEqual(len(matching), 1)

    def test_trusted_key_pins_fail_closed_before_signature_use(self):
        self.publish()
        self.command('openssl', 'touch "$KEENPROXY_PREFIX/signature-used"; exit 1')
        fixture_digest = hashlib.sha256(
            (self.fixtures / 'keenproxy.pem').read_bytes()).hexdigest()
        for label, pin, message, extra in (
                ('unconfigured', 'UNCONFIRMED', 'unconfigured', None),
                ('empty', '', 'unconfigured', None),
                ('invalid', 'g' * 64, 'invalid', None),
                ('mismatch', '0' * 64, 'SHA-256 mismatch', None),
                ('environment cannot override', 'UNCONFIRMED', 'unconfigured',
                 {'trusted_pem_sha256': fixture_digest})):
            with self.subTest(case=label):
                result = self.run_script(INSTALLER, '--version', 'v1.2.4',
                                         pins={'trusted_pem_sha256': pin}, extra_env=extra)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('integrity error', result.stderr)
                self.assertIn(message, result.stderr)
                self.assertFalse((self.prefix / 'signature-used').exists())
                self.assertFalse((self.prefix / self.installed).exists())
                self.assertFalse((self.prefix / self.fresh_barrier).exists())
                self.assertFalse(self.entware_key_path().exists())
                self.assertFalse(self.entware_feed_path().exists())
                self.assertFalse(any(action.startswith(('install ', '--noaction '))
                                     for action in self.action_lines()))
        (self.fixtures / 'SHA256SUMS').write_text('')
        result = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('integrity error: invalid SHA-256 entry for keenproxy.pem', result.stderr)
        self.assertFalse((self.prefix / 'signature-used').exists())

    def test_native_public_key_pin_fails_closed_before_usign(self):
        self.native()
        self.publish()
        self.command('usign', 'touch "$KEENPROXY_PREFIX/usign-used"; exit 1')
        result = self.run_script(INSTALLER, '--version', 'v1.2.4',
                                 pins={'trusted_pub_sha256': 'UNCONFIRMED'})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('integrity error', result.stderr)
        self.assertIn('unconfigured', result.stderr)
        self.assertFalse((self.prefix / 'usign-used').exists())
        self.assertFalse((self.prefix / self.installed).exists())
        self.assertFalse(any(action.startswith(('install ', '--noaction '))
                             for action in self.action_lines()))

    def test_upgrade_requires_managed_installation_and_expected_flags(self):
        self.old_release()
        self.publish()
        old_binary = (self.prefix / self.binary).read_bytes()
        result = self.upgrade('v1.2.4', 'v1.2.3')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('upgrade requires a package-managed installation', result.stderr)
        self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
        self.assertEqual((self.prefix / 'running').read_text(), 'original\n')
        self.assertFalse((self.prefix / 'service-actions').exists())
        self.assertFalse(any(action.startswith(('install ', '--noaction '))
                             for action in self.action_lines()))
        for args, message in (
                (('--upgrade', '--version', 'v1.2.4'),
                 'upgrade requires --version, --expect-current and --expect-variant'),
                (('--migrate', '--upgrade', '--version', 'v1.2.4',
                  '--expect-current', 'v1.2.3', '--expect-variant', 'full'),
                 '--migrate and --upgrade cannot be combined')):
            with self.subTest(args=args):
                failed = self.run_script(INSTALLER, *args)
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn(message, failed.stderr)
                self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
                self.assertFalse((self.prefix / self.installed).exists())

    def test_upgrade_rejects_stale_expected_state_variant_switch_and_downgrade(self):
        self.install_entware('1.2.4')
        old_binary = (self.prefix / self.binary).read_bytes()
        same = self.upgrade('v1.2.4', 'v1.2.4')
        self.assertEqual(same.returncode, 0, same.stderr)
        self.assertIn('already installed', same.stdout)
        self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
        self.publish(version='1.2.5')
        cases = (
            ('stale expected current', ('v1.2.5', 'v1.2.3', 'full'),
             'installed release changed'),
            ('wrong expected variant', ('v1.2.5', 'v1.2.4', 'lite'),
             'installed variant changed'),
            ('variant switch', ('v1.2.5', 'v1.2.4', 'full', '--lite'),
             'cannot switch package variants in place'),
        )
        for label, args, message in cases:
            with self.subTest(case=label):
                before = len(self.action_lines())
                failed = self.upgrade(*args)
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn(message, failed.stderr)
                self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
                self.assertEqual((self.prefix / self.installed).read_text(),
                                 'keenproxy 1.2.4-1\n')
                self.assertEqual((self.prefix / 'running').read_text(), 'package\n')
                self.assertFalse((self.prefix / self.fresh_barrier).exists())
                new_actions = self.action_lines()[before:]
                self.assertFalse(any(action.startswith(('install ', '--noaction '))
                                     for action in new_actions))
        self.publish(version='1.2.3')
        before = len(self.action_lines())
        newer = self.upgrade('v1.2.3', 'v1.2.4')
        self.assertEqual(newer.returncode, 0, newer.stderr)
        self.assertIn('v1.2.4 is already newer than v1.2.3', newer.stdout)
        self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
        self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.4-1\n')
        self.assertFalse(any(action == 'update' or action.startswith(
            ('install ', '--noaction ', 'remove '))
            for action in self.action_lines()[before:]))

    def test_entware_upgrade_persists_key_and_installs_exact_target(self):
        self.install_entware('1.2.4')
        key = self.entware_key_path()
        fixture_key = (self.fixtures / 'keenproxy.pem').read_bytes()
        self.assertTrue(key.is_file())
        self.assertEqual(key.read_bytes(), fixture_key)
        config = self.prefix / self.config
        config.write_text('user configuration\n')
        self.publish(version='1.2.5')
        before = len(self.action_lines())
        result = self.upgrade('v1.2.5', 'v1.2.4')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.5-1\n')
        self.assertEqual((self.prefix / self.record).read_text(),
                         'current v1.2.5\nvariant full\n')
        self.assertEqual((self.prefix / self.binary).read_bytes(),
                         (self.fixtures / 'candidate').read_bytes())
        self.assertEqual(key.read_bytes(), fixture_key)
        self.assertEqual(config.read_text(), 'user configuration\n')
        self.assertEqual((self.prefix / 'running').read_text(), 'package\n')
        self.assertEqual(self.entware_feed_path().read_text(), self.entware_feed_text())
        self.assertFalse((self.prefix / 'etc/opkg/keys').exists())
        self.assertFalse((self.prefix / self.fresh_barrier).exists())
        self.assertFalse((self.prefix / 'forwarding-guard').exists())
        self.assert_entware_actions('keenproxy', before)

    def test_entware_lite_upgrade_keeps_variant_and_package(self):
        self.publish(package='keenproxy-lite')
        fresh = self.run_script(INSTALLER, '--version', 'v1.2.4', '--lite')
        self.assertEqual(fresh.returncode, 0, fresh.stderr)
        self.write('running', 'package\n')
        self.assertEqual((self.prefix / self.owner).read_text(), 'keenproxy-lite\n')
        before = len(self.action_lines())
        self.publish(package='keenproxy-lite', version='1.2.5')
        result = self.upgrade('v1.2.5', 'v1.2.4', 'lite', '--lite')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.prefix / self.installed).read_text(),
                         'keenproxy-lite 1.2.5-1\n')
        self.assertEqual((self.prefix / self.owner).read_text(), 'keenproxy-lite\n')
        self.assertEqual((self.prefix / self.record).read_text(),
                         'current v1.2.5\nvariant lite\n')
        self.assert_entware_actions('keenproxy-lite', before)

    def test_entware_upgrade_checks_persisted_key_and_recovers_older_missing_key(self):
        self.install_entware('1.2.4')
        key = self.entware_key_path()
        fixture_key = (self.fixtures / 'keenproxy.pem').read_bytes()
        old_binary = (self.prefix / self.binary).read_bytes()
        key.write_text('different trusted key\n')
        self.publish(version='1.2.5')
        before = len(self.action_lines())
        failed = self.upgrade('v1.2.5', 'v1.2.4')
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('integrity error', failed.stderr)
        self.assertIn('previously trusted Entware release key differs', failed.stderr)
        self.assertEqual(key.read_text(), 'different trusted key\n')
        self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
        self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.4-1\n')
        self.assertFalse(any(action.startswith(('install ', '--noaction '))
                             for action in self.action_lines()[before:]))
        # Older installations did not persist the key; the pinned key recreates it.
        key.unlink()
        recovered = self.upgrade('v1.2.5', 'v1.2.4')
        self.assertEqual(recovered.returncode, 0, recovered.stderr)
        self.assertEqual(key.read_bytes(), fixture_key)
        self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.5-1\n')

    def test_entware_upgrade_missing_firewall_prerequisite_does_not_install(self):
        self.install_entware('1.2.4')
        old_binary = (self.prefix / self.binary).read_bytes()
        (self.prefix / 'sbin/iptables-restore').unlink()
        self.publish(version='1.2.5')
        before = len(self.action_lines())
        failed = self.upgrade('v1.2.5', 'v1.2.4')
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('dependency error', failed.stderr)
        self.assertIn('iptables-restore', failed.stderr)
        self.assertFalse(any(action.startswith(('install ', '--noaction ', 'update'))
                             for action in self.action_lines()[before:]))
        self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
        self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.4-1\n')
        self.assertEqual((self.prefix / 'running').read_text(), 'package\n')
        self.assertFalse((self.prefix / self.fresh_barrier).exists())

    def test_native_opkg_upgrade_verifies_target_without_prerequisite_provisioning(self):
        self.install_native_opkg('1.2.4')
        config = self.prefix / self.config
        config.write_text('user configuration\n')
        token, prefs, raw_only = self.write_retained()
        (self.prefix / 'enabled').write_text('')
        self.publish(version='1.2.5')
        before = len(self.action_lines())
        result = self.upgrade('v1.2.5', 'v1.2.4')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.5-1\n')
        self.assertEqual((self.prefix / self.record).read_text(),
                         'current v1.2.5\nvariant full\n')
        self.assertEqual((self.prefix / self.binary).read_bytes(),
                         (self.fixtures / 'candidate').read_bytes())
        self.assertEqual((self.prefix / 'etc/opkg/keenproxy.conf').read_text(),
                         'src/gz keenproxy https://github.com/ordo-systems/keen-proxy/'
                         'releases/latest/download\n')
        self.assertEqual((self.prefix / 'etc/opkg/keys/0123456789abcdef').read_text(),
                         'pinned usign key\n')
        self.assertEqual(config.read_text(), 'user configuration\n')
        self.assertEqual(token.read_text(), 'private token\n')
        self.assertEqual(prefs.read_text(), '{"enabled":false,"time":"04:00"}\n')
        self.assertEqual(raw_only.read_text(), '1\n')
        self.assertTrue((self.prefix / 'enabled').exists())
        self.assertEqual((self.prefix / 'running').read_text(), 'package\n')
        self.assertFalse((self.prefix / self.fresh_barrier).exists())
        self.assertFalse((self.prefix / 'forwarding-guard').exists())
        new_actions = self.action_lines()[before:]
        self.assertIn('update', new_actions)
        self.assertIn('--noaction install keenproxy', new_actions)
        self.assertIn('install keenproxy', new_actions)
        self.assertFalse(any('.ipk' in action for action in new_actions), new_actions)
        self.assertFalse(any(action.startswith(('remove', 'upgrade'))
                             for action in new_actions), new_actions)
        self.assertFalse(any(action.startswith(('install coreutils-stat',
                                                'install kmod-', 'install iptables-',
                                                'install ip6tables-'))
                             for action in new_actions), new_actions)

    def test_native_apk_upgrade_uses_upgrade_cli_and_retains_key(self):
        self.install_native_apk('1.2.4')
        config = self.prefix / self.config
        config.write_text('user configuration\n')
        token, prefs, raw_only = self.write_retained()
        self.publish(version='1.2.5')
        before = len(self.action_lines())
        result = self.upgrade('v1.2.5', 'v1.2.4')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.5-r1\n')
        self.assertEqual((self.prefix / self.record).read_text(),
                         'current v1.2.5\nvariant full\n')
        self.assertEqual((self.prefix / self.binary).read_bytes(),
                         (self.fixtures / 'candidate').read_bytes())
        self.assertEqual((self.prefix / 'etc/apk/keys/keenproxy.pem').read_bytes(),
                         b'pinned RSA key\n')
        self.assertEqual((self.prefix / 'etc/apk/repositories.d/keenproxy.list').read_text(),
                         'https://github.com/ordo-systems/keen-proxy/releases/latest/download/'
                         'packages-aarch64_generic.adb\n')
        self.assertEqual(config.read_text(), 'user configuration\n')
        self.assertEqual(token.read_text(), 'private token\n')
        self.assertEqual(prefs.read_text(), '{"enabled":false,"time":"04:00"}\n')
        self.assertEqual(raw_only.read_text(), '1\n')
        self.assertEqual((self.prefix / 'running').read_text(), 'package\n')
        self.assertFalse((self.prefix / self.fresh_barrier).exists())
        self.assertFalse((self.prefix / 'forwarding-guard').exists())
        new_actions = self.action_lines()[before:]
        target = 'keenproxy-1.2.5-r1-aarch64_generic.apk'
        self.assertTrue(any(action.startswith('add --upgrade --simulate ') and
                            action.endswith(target) for action in new_actions), new_actions)
        self.assertTrue(any(action.startswith('add --upgrade ') and
                            not action.startswith('add --upgrade --simulate ') and
                            action.endswith(target) for action in new_actions), new_actions)
        self.assertFalse(any(action.startswith(('update', 'del'))
                             for action in new_actions), new_actions)
        self.assertFalse(any(action.startswith('add ') and '--upgrade' not in action
                             for action in new_actions), new_actions)

    def test_native_opkg_upgrade_failure_before_mutation_retries(self):
        self.install_native_opkg('1.2.4')
        old_binary = (self.prefix / self.binary).read_bytes()
        self.publish(version='1.2.5')
        self.manager_env['FAIL_BEFORE_MUTATION'] = '1'
        failed = self.upgrade('v1.2.5', 'v1.2.4')
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('opkg installation failed', failed.stderr)
        self.assertFalse((self.prefix / self.fresh_barrier).exists())
        self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.4-1\n')
        self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
        self.assertTrue((self.prefix / 'etc/opkg/keys/0123456789abcdef').exists())
        self.manager_env.pop('FAIL_BEFORE_MUTATION')
        retried = self.upgrade('v1.2.5', 'v1.2.4')
        self.assertEqual(retried.returncode, 0, retried.stderr)
        self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.5-1\n')

    def test_native_apk_upgrade_failure_before_mutation_retries(self):
        self.install_native_apk('1.2.4')
        old_binary = (self.prefix / self.binary).read_bytes()
        self.publish(version='1.2.5')
        self.manager_env['FAIL_BEFORE_MUTATION'] = '1'
        failed = self.upgrade('v1.2.5', 'v1.2.4')
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('APK installation failed', failed.stderr)
        self.assertFalse((self.prefix / self.fresh_barrier).exists())
        self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.4-r1\n')
        self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
        self.assertTrue((self.prefix / 'etc/apk/keys/keenproxy.pem').exists())
        self.manager_env.pop('FAIL_BEFORE_MUTATION')
        retried = self.upgrade('v1.2.5', 'v1.2.4')
        self.assertEqual(retried.returncode, 0, retried.stderr)
        self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.5-r1\n')

    def assert_native_missing_prerequisite_blocks_upgrade(self, platform):
        native_installed = self.prefix / 'native-installed'
        native_installed.write_text(''.join(
            line + '\n' for line in native_installed.read_text().splitlines()
            if line != 'coreutils-stat'))
        old_binary = (self.prefix / self.binary).read_bytes()
        self.publish(version='1.2.5')
        before = len(self.action_lines())
        failed = self.upgrade('v1.2.5', 'v1.2.4')
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('dependency error', failed.stderr)
        self.assertIn('missing OpenWrt prerequisite packages', failed.stderr)
        self.assertIn('coreutils-stat', failed.stderr)
        new_actions = self.action_lines()[before:]
        self.assertFalse(any(action.startswith(('update', 'install ', 'add '))
                             for action in new_actions), new_actions)
        self.assertFalse((self.prefix / 'native-refreshed').exists())
        self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
        self.assertEqual((self.prefix / self.installed).read_text(),
                         'keenproxy 1.2.4-r1\n' if platform == 'apk'
                         else 'keenproxy 1.2.4-1\n')
        self.assertFalse((self.prefix / self.fresh_barrier).exists())

    def test_native_opkg_upgrade_missing_prerequisite_never_provisions(self):
        self.install_native_opkg('1.2.4')
        self.assert_native_missing_prerequisite_blocks_upgrade('opkg')

    def test_native_apk_upgrade_missing_prerequisite_never_provisions(self):
        self.install_native_apk('1.2.4')
        self.assert_native_missing_prerequisite_blocks_upgrade('apk')

    def test_native_opkg_upgrade_checks_key_and_feed_continuity(self):
        self.install_native_opkg('1.2.4')
        key = self.prefix / 'etc/opkg/keys/0123456789abcdef'
        feed = self.prefix / 'etc/opkg/keenproxy.conf'
        old_binary = (self.prefix / self.binary).read_bytes()
        key.write_text('other OpenWrt key\n')
        self.publish(version='1.2.5')
        failed = self.upgrade('v1.2.5', 'v1.2.4')
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('integrity error', failed.stderr)
        self.assertIn('previously trusted OpenWrt opkg release key differs', failed.stderr)
        self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
        key.unlink()
        failed = self.upgrade('v1.2.5', 'v1.2.4')
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('missing or different trusted key', failed.stderr)
        self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
        key.write_text('pinned usign key\n')
        feed.write_text('src/gz keenproxy https://untrusted.invalid/feed\n')
        failed = self.upgrade('v1.2.5', 'v1.2.4')
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('integrity error', failed.stderr)
        self.assertIn('existing file differs', failed.stderr)
        self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)

    def test_native_apk_upgrade_checks_key_continuity(self):
        self.install_native_apk('1.2.4')
        key = self.prefix / 'etc/apk/keys/keenproxy.pem'
        key.write_text('other APK key\n')
        old_binary = (self.prefix / self.binary).read_bytes()
        self.publish(version='1.2.5')
        before = len(self.action_lines())
        failed = self.upgrade('v1.2.5', 'v1.2.4')
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('integrity error', failed.stderr)
        self.assertIn('previously trusted OpenWrt APK release key differs', failed.stderr)
        self.assertFalse(any(action.startswith(('add ', 'update', 'del'))
                             for action in self.action_lines()[before:]))
        self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
        key.unlink()
        failed = self.upgrade('v1.2.5', 'v1.2.4')
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('missing or different trusted key', failed.stderr)
        self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)

    def test_fetch_and_integrity_errors_are_distinct_and_actionable(self):
        self.publish()
        self.manager_env['CURL_FAIL_EXIT'] = '7'
        network = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertNotEqual(network.returncode, 0)
        self.assertIn('network error', network.stderr)
        self.assertIn('retry', network.stderr)
        self.assertFalse((self.prefix / self.installed).exists())
        self.manager_env.clear()
        self.manager_env.update(CURL_FAIL_EXIT='22', CURL_FAIL_ASSET='keenproxy.pem')
        missing = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn('missing release asset', missing.stderr)
        self.assertIn('keenproxy.pem', missing.stderr)
        self.assertFalse((self.prefix / self.entware_key_path()).exists())
        self.manager_env.clear()
        (self.fixtures / 'Packages.rsa').write_text('bad signature\n')
        signature = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertNotEqual(signature.returncode, 0)
        self.assertIn('integrity error: Entware index signature verification failed',
                      signature.stderr)
        self.assertFalse((self.prefix / self.installed).exists())
        self.assertFalse(self.entware_feed_path().exists())
        self.assertFalse(self.entware_key_path().exists())

    def test_migration_requires_entware_prerequisites_and_clear_guard_before_stop(self):
        self.old_release()
        self.publish()
        old_binary = (self.prefix / self.binary).read_bytes()
        restore = self.prefix / 'sbin/iptables-restore'
        restore_text = restore.read_text()
        restore.unlink()
        missing = self.migrate()
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn('dependency error', missing.stderr)
        self.assertIn('iptables-restore', missing.stderr)
        self.assertFalse((self.prefix / 'service-actions').exists())
        self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
        self.assertEqual((self.prefix / 'running').read_text(), 'original\n')
        self.assertFalse((self.prefix / self.migration).exists())
        self.assertFalse((self.prefix / self.installed).exists())
        self.write('sbin/iptables-restore', restore_text, executable=True)
        (self.prefix / 'forwarding-guard').write_text('')
        guarded = self.migrate()
        self.assertNotEqual(guarded.returncode, 0)
        self.assertIn('package forwarding guard remains active', guarded.stderr)
        self.assertIn('forwarding guard remains active', guarded.stderr)
        self.assertFalse((self.prefix / 'service-actions').exists())
        self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
        self.assertEqual((self.prefix / 'running').read_text(), 'original\n')
        self.assertTrue((self.prefix / 'forwarding-guard').exists())
        marker = self.prefix / self.migration
        self.assertTrue(marker.is_file())
        work = Path(marker.read_text().strip())
        self.assertTrue(work.is_dir())
        self.assertTrue((work / 'installer.pid').is_file())
        self.assertIn(f'recovery directory: {work}', guarded.stderr)

    def test_migration_validates_expected_state_and_retains_files(self):
        self.old_release()
        self.publish()
        config = self.prefix / self.config
        config.write_text('retained configuration\n')
        token, prefs, raw_only = self.write_retained()
        old_binary = (self.prefix / self.binary).read_bytes()
        for expected_current, expected_variant, message in (
                ('v1.2.2', 'full', 'installed release or variant changed'),
                ('v1.2.3', 'lite', 'installed release or variant changed')):
            with self.subTest(expected_current=expected_current, expected_variant=expected_variant):
                failed = self.run_script(
                    INSTALLER, '--migrate', '--version', 'v1.2.4',
                    '--expect-current', expected_current, '--expect-variant', expected_variant)
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn(message, failed.stderr)
                self.assertFalse((self.prefix / 'service-actions').exists())
                self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
                self.assertEqual(config.read_text(), 'retained configuration\n')
                self.assertEqual(token.read_text(), 'private token\n')
                self.assertEqual(prefs.read_text(), '{"enabled":false,"time":"04:00"}\n')
                self.assertEqual(raw_only.read_text(), '1\n')
                self.assertFalse((self.prefix / self.migration).exists())
        self.publish(version='1.2.2')
        downgrade = self.run_script(
            INSTALLER, '--migrate', '--version', 'v1.2.2',
            '--expect-current', 'v1.2.3', '--expect-variant', 'full')
        self.assertNotEqual(downgrade.returncode, 0)
        self.assertIn('downgrade', downgrade.stderr)
        self.assertFalse((self.prefix / 'service-actions').exists())
        self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
        self.publish()
        result = self.migrate()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(config.read_text(), 'retained configuration\n')
        self.assertEqual(token.read_text(), 'private token\n')
        self.assertEqual(prefs.read_text(), '{"enabled":false,"time":"04:00"}\n')
        self.assertEqual(raw_only.read_text(), '1\n')
        self.assertEqual((self.prefix / self.owner).read_text(), 'keenproxy\n')
        self.assertEqual((self.prefix / self.record).read_text(),
                         'current v1.2.4\nvariant full\n')
        self.assertEqual(self.entware_key_path().read_bytes(),
                         (self.fixtures / 'keenproxy.pem').read_bytes())
        self.assertEqual(self.entware_feed_path().read_text(), self.entware_feed_text())
        self.assertEqual((self.prefix / 'running').read_text(), 'package\n')
        self.assertFalse((self.prefix / self.migration).exists())
        self.assertFalse((self.prefix / 'forwarding-guard').exists())

    def test_failed_migration_restores_retained_files_and_raw_only_marker(self):
        self.old_release()
        self.publish()
        config = self.prefix / self.config
        config.write_text('retained configuration\n')
        token, prefs, raw_only = self.write_retained()
        old_binary = (self.prefix / self.binary).read_bytes()
        old_service = (self.prefix / self.service).read_bytes()
        old_record = (self.prefix / self.record).read_bytes()
        self.manager_env.update(FAIL_PACKAGE_INSTALL='1', FAIL_MUTATE_RETAINED='1')
        failed = self.migrate()
        self.assertNotEqual(failed.returncode, 0)
        self.assertNotIn('rollback incomplete', failed.stderr)
        self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
        self.assertEqual((self.prefix / self.service).read_bytes(), old_service)
        self.assertEqual((self.prefix / self.record).read_bytes(), old_record)
        self.assertEqual(config.read_text(), 'retained configuration\n')
        self.assertEqual(token.read_text(), 'private token\n')
        self.assertEqual(prefs.read_text(), '{"enabled":false,"time":"04:00"}\n')
        self.assertEqual(raw_only.read_text(), '1\n')
        self.assertEqual((self.prefix / 'running').read_text(), 'original\n')
        self.assertFalse((self.prefix / self.owner).exists())
        self.assertFalse((self.prefix / self.installed).exists())
        self.assertFalse(self.entware_key_path().exists())
        self.assertFalse(self.entware_feed_path().exists())
        self.assertFalse((self.prefix / self.migration).exists())
        self.assertFalse((self.prefix / 'forwarding-guard').exists())

    def test_incomplete_migration_rollback_preserves_raw_only_and_recovery(self):
        self.old_release()
        self.publish()
        token, prefs, raw_only = self.write_retained()
        self.manager_env.update(FAIL_PACKAGE_INSTALL='1', FAIL_PACKAGE_REMOVE='1')
        failed = self.migrate()
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('rollback incomplete', failed.stderr)
        self.assertEqual(token.read_text(), 'private token\n')
        self.assertEqual(prefs.read_text(), '{"enabled":false,"time":"04:00"}\n')
        self.assertEqual(raw_only.read_text(), '1\n')
        self.assertTrue((self.prefix / 'forwarding-guard').exists())
        self.assertTrue((self.prefix / self.migration).is_file())
        self.assertFalse(self.entware_feed_path().exists())
        self.assertFalse(self.entware_key_path().exists())
        recovery = Path((self.prefix / self.migration).read_text().strip())
        self.assertEqual((recovery / 'config.backup').read_text(), 'user configuration\n')

    def test_migration_respects_existing_entware_key_continuity(self):
        self.old_release()
        self.publish()
        key = self.entware_key_path()
        key.parent.mkdir(parents=True, exist_ok=True)
        key.write_text('earlier trusted key\n')
        old_binary = (self.prefix / self.binary).read_bytes()
        failed = self.migrate()
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('integrity error', failed.stderr)
        self.assertIn('previously trusted Entware release key differs', failed.stderr)
        self.assertEqual(key.read_text(), 'earlier trusted key\n')
        self.assertFalse((self.prefix / 'service-actions').exists())
        self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
        self.assertEqual((self.prefix / 'running').read_text(), 'original\n')
        self.assertFalse((self.prefix / self.installed).exists())
        self.assertFalse((self.prefix / self.migration).exists())
        self.assertFalse(self.entware_feed_path().exists())

    def recovery_from_stderr(self, result):
        matches = re.findall(r'recovery directory: ([^\n;]+)', result.stderr)
        self.assertTrue(matches, result.stderr)
        paths = {Path(match.strip()) for match in matches}
        self.assertEqual(len(paths), 1, matches)
        work = paths.pop()
        self.assertTrue(work.is_dir(), work)
        return work

    def test_transaction_pid_and_barrier_cover_fresh_migration_and_upgrade(self):
        for mode in ('fresh', 'migrate', 'upgrade'):
            with self.subTest(mode=mode):
                self.setUp()
                evidence = self.prefix / 'transaction-evidence'
                self.manager_env['TRANSACTION_EVIDENCE'] = str(evidence)
                if mode == 'fresh':
                    self.publish()
                    result = self.run_script(INSTALLER, '--version', 'v1.2.4')
                    barrier_name = 'package-install-in-progress'
                elif mode == 'migrate':
                    self.old_release()
                    self.publish()
                    result = self.migrate()
                    barrier_name = 'migration-in-progress'
                else:
                    self.install_entware('1.2.4')
                    evidence.write_text('')
                    self.publish(version='1.2.5')
                    result = self.upgrade('v1.2.5', 'v1.2.4')
                    barrier_name = 'package-install-in-progress'
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('installed via opkg', result.stdout)
                observations = self.evidence_lines()
                self.assertEqual(len(observations), 1, observations)
                self.assertEqual(observations[0][:2], ['install', barrier_name])
                self.assertRegex(observations[0][2], r'^[0-9]+$')
                self.assertNotEqual(observations[0][2], '1')
                self.assertFalse((self.prefix / self.fresh_barrier).exists())
                self.assertFalse((self.prefix / self.migration).exists())
                self.assertEqual(
                    list((self.prefix / 'share/keenproxy').glob('keenproxy-package.*')), [])
                self.assertFalse((self.prefix / 'var/lock/keenproxy-install.lock').exists())

    def test_transaction_pid_work_is_protected_and_reported_on_cleanup_failure(self):
        evidence = self.prefix / 'transaction-evidence'
        self.manager_env['TRANSACTION_EVIDENCE'] = str(evidence)
        self.publish()
        barrier = self.prefix / self.fresh_barrier
        self.fail_cleanup('rm', exact=[barrier])
        failed = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assert_cleanup_failure(
            failed, 'could not remove package transaction marker', barrier)
        self.assertTrue(barrier.is_file() and not barrier.is_symlink())
        work = self.retained_work(failed, barrier)
        self.assertEqual(barrier.read_text(), f'{work}\n')
        self.assertTrue(work.is_dir() and not work.is_symlink())
        self.assertEqual(work.stat().st_mode & 0o777, 0o700)
        pid_file = work / 'installer.pid'
        self.assertTrue(pid_file.is_file() and not pid_file.is_symlink())
        self.assertEqual(pid_file.stat().st_mode & 0o777, 0o600)
        self.assertEqual(pid_file.stat().st_uid, os.geteuid())
        pid = pid_file.read_text()
        self.assertRegex(pid, r'^[0-9]+\n$')
        self.assertEqual(
            self.evidence_lines(),
            [['install', 'package-install-in-progress', pid.strip()]])
        self.assertFalse((self.prefix / 'var/lock/keenproxy-install.lock').exists())

    def test_cleanup_failure_releasing_action_lock_reports_and_retains_work(self):
        self.old_release()
        self.publish()
        action_lock = self.prefix / 'var/run/keenproxy/action.lock'
        self.fail_cleanup('rmdir', exact=[action_lock])
        failed = self.migrate()
        self.assert_cleanup_failure(
            failed, 'could not release service action lock', action_lock)
        self.assertTrue(action_lock.is_dir())
        work = self.recovery_from_stderr(failed)
        self.assertTrue((work / 'installer.pid').is_file())
        self.assertFalse((self.prefix / 'var/lock/keenproxy-install.lock').exists())

    def test_cleanup_failure_releasing_installer_lock_reports_and_retains_work(self):
        self.publish()
        lock = self.prefix / 'var/lock/keenproxy-install.lock'
        self.fail_cleanup('rmdir', exact=[lock])
        failed = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assert_cleanup_failure(failed, 'could not release installer lock', lock)
        self.assertTrue(lock.is_dir())
        work = self.recovery_from_stderr(failed)
        self.assertTrue((work / 'installer.pid').is_file())
        self.assertFalse((self.prefix / self.fresh_barrier).exists())

    def test_cleanup_failure_removing_work_reports_recovery_path(self):
        self.publish()
        self.fail_cleanup('rm', patterns=['*/share/keenproxy/keenproxy-package.??????'])
        failed = self.run_script(INSTALLER, '--version', 'v1.2.4')
        work = self.recovery_from_stderr(failed)
        self.assert_cleanup_failure(
            failed, 'could not remove recovery directory', work)
        self.assertTrue(work.is_dir())
        self.assertTrue((work / 'installer.pid').is_file())
        self.assertFalse((self.prefix / self.fresh_barrier).exists())
        self.assertFalse((self.prefix / 'var/lock/keenproxy-install.lock').exists())

    def test_cleanup_failure_removing_publish_temp_reports_path_and_recovery(self):
        self.publish()
        self.fail_cleanup('rm', patterns=['*/.keenproxy-publish.??????'])
        failed = self.run_script(INSTALLER, '--version', 'v1.2.4')
        publish_tmp = next((self.prefix / 'share/keenproxy').glob('.keenproxy-publish.*'))
        self.assert_cleanup_failure(
            failed, 'could not remove publish temporary directory', publish_tmp)
        work = self.recovery_from_stderr(failed)
        self.assertIn(f'recovery directory: {work}', failed.stderr)
        self.assertTrue(publish_tmp.is_dir())
        self.assertFalse((self.prefix / self.installed).exists())

    def test_cleanup_failure_removing_feed_and_key_preserves_initial_error(self):
        self.native()
        self.publish()
        feed = self.prefix / 'etc/opkg/keenproxy.conf'
        key = self.prefix / 'etc/opkg/keys/0123456789abcdef'
        self.fail_cleanup('rm', exact=[feed, key])
        self.manager_env['FAIL_PACKAGE_INSTALL'] = '1'
        failed = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertIn('opkg installation failed', failed.stderr)
        self.assertIn('KeenProxy: cleanup failed:', failed.stderr)
        self.assertIn(f'could not remove feed file {feed}', failed.stderr)
        self.assertIn(f'could not remove key file {key}', failed.stderr)
        self.assertNotIn('installed via', failed.stdout)
        self.assertNotEqual(failed.returncode, 0)
        self.assertTrue(feed.is_file())
        self.assertTrue(key.is_file())
        barrier = self.prefix / self.fresh_barrier
        self.assertTrue(barrier.is_file())
        work = self.retained_work(failed, barrier)
        self.assertTrue((work / 'installer.pid').is_file())
        self.assertIn(f'recovery directory: {work}', failed.stderr)

    def test_cleanup_failure_removing_entware_key_preserves_initial_error(self):
        self.old_release()
        self.publish()
        key = self.entware_key_path()
        self.fail_cleanup('rm', exact=[key])
        self.manager_env['FAIL_PACKAGE_INSTALL'] = '1'
        failed = self.migrate()
        self.assertIn('opkg installation failed', failed.stderr)
        self.assert_cleanup_failure(failed, 'could not remove key file', key)
        self.assertTrue(key.is_file())
        marker = self.prefix / self.migration
        self.assertTrue(marker.is_file())
        work = self.retained_work(failed, marker)
        self.assertTrue((work / 'installer.pid').is_file())
        self.assertEqual((self.prefix / 'running').read_text(), 'original\n')
        self.assertFalse((self.prefix / self.installed).exists())

    def test_interrupted_transaction_marker_blocks_fresh_migration_and_upgrade(self):
        for mode in ('fresh', 'migrate', 'upgrade'):
            with self.subTest(mode=mode):
                self.setUp()
                if mode == 'fresh':
                    self.publish()
                    marker = self.prefix / self.fresh_barrier
                    args = ('--version', 'v1.2.4')
                    old_binary = None
                elif mode == 'migrate':
                    self.old_release()
                    self.publish()
                    marker = self.prefix / self.migration
                    args = ('--migrate', '--version', 'v1.2.4',
                            '--expect-current', 'v1.2.3', '--expect-variant', 'full')
                    old_binary = (self.prefix / self.binary).read_bytes()
                else:
                    self.install_entware('1.2.4')
                    self.publish(version='1.2.5')
                    marker = self.prefix / self.fresh_barrier
                    args = ('--upgrade', '--version', 'v1.2.5',
                            '--expect-current', 'v1.2.4', '--expect-variant', 'full')
                    old_binary = (self.prefix / self.binary).read_bytes()
                marker.parent.mkdir(parents=True, exist_ok=True)
                fake = marker.parent / 'keenproxy-package.STALE1'
                fake.mkdir()
                (fake / 'installer.pid').write_text('999999\n')
                marker.write_text(f'{fake}\n')
                before_actions = len(self.action_lines())
                result = self.run_script(INSTALLER, *args)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('package transaction is interrupted', result.stderr)
                self.assertEqual(marker.read_text(), f'{fake}\n')
                self.assertTrue(fake.is_dir())
                self.assertEqual(len(self.action_lines()), before_actions)
                if old_binary is not None:
                    self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
                    self.assertTrue((self.prefix / 'running').exists())
                else:
                    self.assertFalse((self.prefix / self.binary).exists())
                    self.assertFalse((self.prefix / self.installed).exists())

    def test_linked_or_directory_transaction_marker_fails_closed(self):
        for label in ('symlink', 'directory'):
            with self.subTest(kind=label):
                self.setUp()
                self.publish()
                marker = self.prefix / self.fresh_barrier
                marker.parent.mkdir(parents=True, exist_ok=True)
                target = self.prefix / 'marker-target'
                target.write_text('keep\n')
                if label == 'symlink':
                    marker.symlink_to(target)
                else:
                    marker.mkdir()
                    (marker / 'keep').write_text('keep\n')
                result = self.run_script(INSTALLER, '--version', 'v1.2.4')
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('unsupported symlink destination' if label == 'symlink'
                              else 'not a regular file', result.stderr)
                self.assertEqual(self.action_lines(), [])
                self.assertFalse((self.prefix / self.installed).exists())
                self.assertEqual(target.read_text(), 'keep\n')
                if label == 'symlink':
                    self.assertTrue(marker.is_symlink())
                else:
                    self.assertEqual((marker / 'keep').read_text(), 'keep\n')

    def test_existing_installer_lock_blocks_before_writes(self):
        self.publish()
        lock = self.prefix / 'var/lock/keenproxy-install.lock'
        lock.mkdir(parents=True)
        result = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('installer lock is in use or unrecognized', result.stderr)
        self.assertTrue(lock.is_dir())
        self.assertFalse((self.prefix / self.binary).exists())
        self.assertFalse((self.prefix / self.installed).exists())
        self.assertEqual(self.action_lines(), [])

    def test_entware_registers_https_latest_feed_and_preserves_foreign_opkg_files(self):
        foreign = {
            'etc/opkg/distfeeds.conf': 'src/gz entware https://example.invalid/entware\n',
            'etc/opkg/customfeeds.conf': 'src/gz custom https://example.invalid/custom\n',
            'etc/opkg.conf': ('dest root /\nlists_dir ext /opt/var/opkg-lists\n'
                              'arch all 100\narch aarch64-3.10 160\n'),
        }
        for path, text in foreign.items():
            self.write(path, text)
        self.publish()
        result = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertEqual(result.returncode, 0, result.stderr)
        feed = self.entware_feed_path()
        self.assertTrue(feed.is_file() and not feed.is_symlink())
        self.assertEqual(feed.read_text(), self.entware_feed_text())
        self.assertEqual(feed.stat().st_mode & 0o777, 0o644)
        self.assertEqual(self.entware_key_path().read_bytes(),
                         (self.fixtures / 'keenproxy.pem').read_bytes())
        for path, text in foreign.items():
            self.assertEqual((self.prefix / path).read_text(), text)
        self.assertFalse((self.prefix / 'etc/opkg/keys').exists())
        self.assert_entware_actions('keenproxy')

    def test_entware_upgrade_without_previous_feed_registers_feed(self):
        self.install_entware('1.2.4')
        feed = self.entware_feed_path()
        feed.unlink()
        foreign = {
            'etc/opkg/distfeeds.conf': 'src/gz entware https://example.invalid/entware\n',
            'etc/opkg/customfeeds.conf': 'src/gz custom https://example.invalid/custom\n',
        }
        for path, text in foreign.items():
            self.write(path, text)
        old_key = self.entware_key_path().read_bytes()
        self.publish(version='1.2.5')
        before = len(self.action_lines())
        result = self.upgrade('v1.2.5', 'v1.2.4')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(feed.read_text(), self.entware_feed_text())
        self.assertEqual(self.entware_key_path().read_bytes(), old_key)
        for path, text in foreign.items():
            self.assertEqual((self.prefix / path).read_text(), text)
        self.assertFalse((self.prefix / 'etc/opkg/keys').exists())
        self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.5-1\n')
        self.assert_entware_actions('keenproxy', before)

    def test_entware_existing_different_feed_blocks_fresh_and_upgrade_without_changes(self):
        foreign_feed = 'src/gz keenproxy https://untrusted.invalid/feed\n'
        other = 'src/gz entware https://example.invalid/entware\n'
        with self.subTest(mode='fresh'):
            self.publish()
            self.write('etc/opkg/keenproxy.conf', foreign_feed)
            self.write('etc/opkg/distfeeds.conf', other)
            result = self.run_script(INSTALLER, '--version', 'v1.2.4')
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('integrity error: existing file differs', result.stderr)
            self.assertEqual(self.entware_feed_path().read_text(), foreign_feed)
            self.assertEqual((self.prefix / 'etc/opkg/distfeeds.conf').read_text(), other)
            self.assertFalse(self.entware_key_path().exists())
            self.assertFalse((self.prefix / self.installed).exists())
            self.assertFalse((self.prefix / self.owner).exists())
            self.assertFalse((self.prefix / self.fresh_barrier).exists())
            self.assertFalse(any(action.startswith(('install ', '--noaction ', 'update'))
                                 for action in self.action_lines()))
        with self.subTest(mode='upgrade'):
            self.setUp()
            self.install_entware('1.2.4')
            self.write('etc/opkg/keenproxy.conf', foreign_feed)
            self.write('etc/opkg/distfeeds.conf', other)
            old_binary = (self.prefix / self.binary).read_bytes()
            old_key = self.entware_key_path().read_bytes()
            self.publish(version='1.2.5')
            before = len(self.action_lines())
            failed = self.upgrade('v1.2.5', 'v1.2.4')
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn('integrity error: existing file differs', failed.stderr)
            self.assertEqual(self.entware_feed_path().read_text(), foreign_feed)
            self.assertEqual((self.prefix / 'etc/opkg/distfeeds.conf').read_text(), other)
            self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
            self.assertEqual(self.entware_key_path().read_bytes(), old_key)
            self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.4-1\n')
            self.assertEqual((self.prefix / 'running').read_text(), 'package\n')
            self.assertFalse((self.prefix / 'service-actions').exists())
            self.assertFalse((self.prefix / self.fresh_barrier).exists())
            new_actions = self.action_lines()[before:]
            self.assertFalse(any(action.startswith(('install ', '--noaction ', 'update'))
                                 for action in new_actions))

    def test_entware_matching_existing_feed_survives_failed_install(self):
        self.publish()
        feed = self.entware_feed_path()
        self.write('etc/opkg/keenproxy.conf', self.entware_feed_text())
        self.manager_env['FAIL_PACKAGE_INSTALL'] = '1'
        result = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('opkg installation failed', result.stderr)
        self.assertTrue(feed.is_file())
        self.assertEqual(feed.read_text(), self.entware_feed_text())
        self.assertFalse(self.entware_key_path().exists())
        self.assertFalse((self.prefix / self.installed).exists())
        self.assertFalse((self.prefix / self.owner).exists())
        self.assertFalse((self.prefix / self.fresh_barrier).exists())

    def test_entware_integrity_failure_does_not_register_feed_or_touch_foreign_files(self):
        foreign = 'src/gz entware https://example.invalid/entware\n'
        for issue in ('key pin', 'index signature'):
            with self.subTest(issue=issue):
                self.setUp()
                self.publish()
                self.write('etc/opkg/distfeeds.conf', foreign)
                pins = None
                if issue == 'key pin':
                    pins = {'trusted_pem_sha256': '0' * 64}
                else:
                    (self.fixtures / 'Packages.rsa').write_text('bad signature\n')
                result = self.run_script(INSTALLER, '--version', 'v1.2.4', pins=pins)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('integrity error', result.stderr)
                self.assertFalse(self.entware_feed_path().exists())
                self.assertFalse(self.entware_key_path().exists())
                self.assertEqual((self.prefix / 'etc/opkg/distfeeds.conf').read_text(), foreign)
                self.assertFalse((self.prefix / self.installed).exists())
                self.assertFalse((self.prefix / self.fresh_barrier).exists())

    def test_entware_incomplete_feed_registration_rolls_back_key_and_feed(self):
        self.publish()
        foreign = 'src/gz entware https://example.invalid/entware\n'
        self.write('etc/opkg/distfeeds.conf', foreign)
        self.command('cat', '''
case "${1:-}" in
    */keenproxy-package.*/feed) printf 'incomplete'; exit 28 ;;
    *) exec /bin/cat "$@" ;;
esac
''')
        result = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('cannot register', result.stderr)
        self.assertFalse(self.entware_feed_path().exists())
        self.assertFalse(self.entware_key_path().exists())
        self.assertFalse((self.prefix / self.installed).exists())
        self.assertFalse((self.prefix / self.fresh_barrier).exists())
        self.assertFalse(list((self.prefix / 'etc/opkg').glob('.keenproxy-publish.*')))
        self.assertEqual((self.prefix / 'etc/opkg/distfeeds.conf').read_text(), foreign)

    def test_entware_failed_install_rolls_back_feed_registration_for_all_modes(self):
        foreign_text = 'src/gz entware https://example.invalid/entware\n'
        with self.subTest(mode='fresh'):
            self.publish()
            foreign = self.write('etc/opkg/distfeeds.conf', foreign_text)
            self.manager_env['FAIL_PACKAGE_INSTALL'] = '1'
            failed = self.run_script(INSTALLER, '--version', 'v1.2.4')
            self.assertNotEqual(failed.returncode, 0)
            self.assertFalse(self.entware_feed_path().exists())
            self.assertFalse(self.entware_key_path().exists())
            self.assertEqual(foreign.read_text(), foreign_text)
            self.assertFalse((self.prefix / self.installed).exists())
            self.assertFalse((self.prefix / self.fresh_barrier).exists())
        with self.subTest(mode='migrate'):
            self.setUp()
            self.old_release()
            self.publish()
            foreign = self.write('etc/opkg/distfeeds.conf', foreign_text)
            old_binary = (self.prefix / self.binary).read_bytes()
            self.manager_env['FAIL_PACKAGE_INSTALL'] = '1'
            failed = self.migrate()
            self.assertNotEqual(failed.returncode, 0)
            self.assertFalse(self.entware_feed_path().exists())
            self.assertFalse(self.entware_key_path().exists())
            self.assertEqual(foreign.read_text(), foreign_text)
            self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
            self.assertEqual((self.prefix / 'running').read_text(), 'original\n')
            self.assertFalse((self.prefix / self.installed).exists())
            self.assertFalse((self.prefix / self.migration).exists())
        with self.subTest(mode='upgrade'):
            self.setUp()
            self.install_entware('1.2.4')
            self.entware_feed_path().unlink()
            foreign = self.write('etc/opkg/distfeeds.conf', foreign_text)
            old_binary = (self.prefix / self.binary).read_bytes()
            old_record = (self.prefix / self.record).read_bytes()
            old_key = self.entware_key_path().read_bytes()
            self.publish(version='1.2.5')
            self.manager_env['FAIL_BEFORE_MUTATION'] = '1'
            failed = self.upgrade('v1.2.5', 'v1.2.4')
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn('opkg installation failed', failed.stderr)
            self.assertFalse(self.entware_feed_path().exists())
            self.assertEqual(self.entware_key_path().read_bytes(), old_key)
            self.assertEqual(foreign.read_text(), foreign_text)
            self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
            self.assertEqual((self.prefix / self.record).read_bytes(), old_record)
            self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.4-1\n')
            self.assertEqual((self.prefix / 'running').read_text(), 'package\n')
            self.assertFalse((self.prefix / self.fresh_barrier).exists())
            self.assertEqual(
                list((self.prefix / 'share/keenproxy').glob('keenproxy-package.*')), [])
            self.assertFalse((self.prefix / 'var/lock/keenproxy-install.lock').exists())

    def test_transient_publish_temp_removal_failure_is_diagnosed_and_rolled_back(self):
        self.publish()
        foreign_text = 'src/gz entware https://example.invalid/entware\n'
        self.write('etc/opkg/distfeeds.conf', foreign_text)
        marker = self.prefix / 'transient-rm-state'
        state = shlex.quote(str(marker))
        self.command('rm', f'''
for arg do
    case "$arg" in
        */.keenproxy-publish.*)
            if [ ! -e {state} ]; then
                : > {state}
                exit 35
            fi ;;
    esac
done
exec /bin/rm "$@"
''')
        result = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertTrue(marker.exists())
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('could not remove publish temporary directory', result.stderr)
        self.assertIn('.keenproxy-publish.', result.stderr)
        self.assertIn('recovery directory:', result.stderr)
        self.assertNotIn('installed via', result.stdout)
        self.assertFalse(self.entware_feed_path().exists())
        self.assertFalse(self.entware_key_path().exists())
        self.assertFalse((self.prefix / self.installed).exists())
        self.assertFalse((self.prefix / self.fresh_barrier).exists())
        self.assertEqual(list((self.prefix / 'etc/opkg').glob('.keenproxy-publish.*')), [])
        self.assertEqual(
            list((self.prefix / 'share/keenproxy').glob('keenproxy-package.*')), [])
        self.assertFalse((self.prefix / 'var/lock/keenproxy-install.lock').exists())
        self.assertEqual((self.prefix / 'etc/opkg/distfeeds.conf').read_text(), foreign_text)

    def newer_fixture_copy(self, version='1.2.5'):
        hold = self.root / 'fixtures-hold'
        newer = self.root / 'fixtures-newer'
        for path in (hold, newer):
            if path.exists():
                shutil.rmtree(path)
        shutil.copytree(self.fixtures, hold)
        self.publish(version=version)
        shutil.copytree(self.fixtures, newer)
        shutil.rmtree(self.fixtures)
        shutil.copytree(hold, self.fixtures)
        shutil.rmtree(hold)
        return newer

    def test_entware_full_and_lite_fresh_and_upgrade_use_signed_feed_by_name(self):
        for package, variant, extra in (('keenproxy', 'full', ()),
                                        ('keenproxy-lite', 'lite', ('--lite',))):
            with self.subTest(package=package):
                self.setUp()
                self.publish(version='1.2.4', package=package)
                fresh = self.run_script(INSTALLER, '--version', 'v1.2.4', *extra)
                self.assertEqual(fresh.returncode, 0, fresh.stderr)
                self.assert_entware_actions(package)
                self.assertEqual((self.prefix / self.installed).read_text(),
                                 f'{package} 1.2.4-1\n')
                self.assertEqual((self.prefix / self.owner).read_text(), f'{package}\n')
                self.assertEqual((self.prefix / self.record).read_text(),
                                 f'current v1.2.4\nvariant {variant}\n')
                cache = self.entware_cache_dir()
                self.assertEqual((cache / 'keenproxy').read_bytes(),
                                 (self.fixtures / 'Packages.gz').read_bytes())
                self.assertFalse((cache / 'keenproxy.sig').exists())
                self.assertEqual(self.entware_feed_path().read_text(),
                                 self.entware_feed_text())
                self.assertEqual(self.entware_key_path().read_bytes(),
                                 (self.fixtures / 'keenproxy.pem').read_bytes())
                self.publish(version='1.2.5', package=package)
                before = len(self.action_lines())
                upgraded = self.upgrade('v1.2.5', 'v1.2.4', variant, *extra)
                self.assertEqual(upgraded.returncode, 0, upgraded.stderr)
                self.assert_entware_actions(package, before)
                self.assertEqual((self.prefix / self.installed).read_text(),
                                 f'{package} 1.2.5-1\n')
                self.assertEqual((self.prefix / self.owner).read_text(), f'{package}\n')
                self.assertEqual((self.prefix / self.record).read_text(),
                                 f'current v1.2.5\nvariant {variant}\n')
                self.assertEqual((cache / 'keenproxy').read_bytes(),
                                 (self.fixtures / 'Packages.gz').read_bytes())

    def test_entware_migration_uses_by_name_noaction_force_overwrite_preflight(self):
        self.old_release()
        self.publish()
        result = self.migrate()
        self.assertEqual(result.returncode, 0, result.stderr)
        actions = self.assert_entware_actions('keenproxy', preflight='--noaction --force-overwrite')
        self.assertIn('--noaction --force-overwrite install keenproxy', actions)
        self.assertIn('install keenproxy', actions)
        self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.4-1\n')
        self.assertEqual((self.prefix / self.owner).read_text(), 'keenproxy\n')
        self.assertEqual((self.entware_cache_dir() / 'keenproxy').read_bytes(),
                         (self.fixtures / 'Packages.gz').read_bytes())
        self.assertEqual(self.entware_feed_path().read_text(), self.entware_feed_text())
        self.assertEqual(self.entware_key_path().read_bytes(),
                         (self.fixtures / 'keenproxy.pem').read_bytes())

    def test_entware_rejects_missing_stale_tampered_or_invalid_cached_index_before_install(self):
        for case in ('missing', 'stale', 'tampered', 'invalid'):
            with self.subTest(case=case):
                self.setUp()
                self.publish()
                cache = self.entware_cache_dir()
                if case == 'missing':
                    self.manager_env['OPKG_UPDATE_NO_WRITE'] = '1'
                    expected = 'Entware KeenProxy cached index is missing'
                elif case == 'stale':
                    cache.mkdir(parents=True, exist_ok=True)
                    stale = ('Package: keenproxy\nArchitecture: aarch64-3.10\n'
                             'Version: 1.2.3-1\nFilename: keenproxy_1.2.3-1_aarch64-3.10.ipk\n'
                             f'SHA256sum: {"0" * 64}\n\n')
                    (cache / 'keenproxy').write_bytes(gzip.compress(stale.encode()))
                    self.manager_env['OPKG_UPDATE_NO_WRITE'] = '1'
                    expected = 'Entware KeenProxy cached index is stale or differs'
                elif case == 'tampered':
                    tampered = self.root / 'tampered-Packages.gz'
                    tampered.write_bytes(gzip.compress(
                        (self.fixtures / 'Packages').read_bytes() + b'\n'))
                    self.manager_env['OPKG_UPDATE_INDEX_SOURCE'] = str(tampered)
                    expected = 'Entware KeenProxy cached index is stale or differs'
                else:
                    invalid = self.root / 'invalid-Packages.gz'
                    invalid.write_text('not a gzip index\n')
                    self.manager_env['OPKG_UPDATE_INDEX_SOURCE'] = str(invalid)
                    expected = 'not a valid gzip index'
                failed = self.run_script(INSTALLER, '--version', 'v1.2.4')
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn(expected, failed.stderr)
                actions = self.action_lines()
                self.assertIn('update', actions)
                self.assertFalse(any(action.startswith(
                    ('--noaction ', 'install ')) for action in actions))
                self.assertFalse(any('.ipk' in action for action in actions))
                for path in (self.installed, self.binary, self.owner,
                             self.fresh_barrier, 'var/lock/keenproxy-install.lock'):
                    self.assertFalse((self.prefix / path).exists(), path)
                self.assertFalse(self.entware_feed_path().exists())
                self.assertFalse(self.entware_key_path().exists())

    def test_entware_verifies_actual_cached_index_rsa_over_cache_bytes(self):
        self.command('openssl', '''
printf '%s\\n' "$4" >> "$KEENPROXY_PREFIX/openssl-keys"
printf '%s\\n' "$7" >> "$KEENPROXY_PREFIX/openssl-targets"
test "$1 $2 $3" = "dgst -sha256 -verify"
test "$(cat "$4")" = 'pinned RSA key'
test "$5" = -signature
test "$(cat "$6")" = 'matching detached signature'
cmp "$7" "$FIXTURES/Packages"
''')
        self.publish()
        result = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertEqual(result.returncode, 0, result.stderr)
        targets = (self.prefix / 'openssl-targets').read_text().splitlines()
        self.assertGreaterEqual(len(targets), 2, targets)
        self.assertEqual(Path(targets[0]).name, 'Packages')
        self.assertTrue(all(Path(target).name == 'cached.Packages'
                            for target in targets[1:]), targets)
        self.assertTrue(all(Path(target).parent == Path(targets[0]).parent
                            for target in targets), targets)
        keys = (self.prefix / 'openssl-keys').read_text().splitlines()
        self.assertGreaterEqual(len(keys), 2, keys)
        self.assertTrue(all(Path(key).parent == Path(targets[0]).parent
                            for key in keys), keys)
        self.assertTrue(all(Path(key).name == 'keenproxy.pem' for key in keys), keys)
        self.assertNotIn(str(self.entware_key_path()), keys)
        self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.4-1\n')

    def test_entware_rejects_cached_index_rsa_failure_before_install(self):
        self.command('openssl', '''
printf '%s\\n' "$7" >> "$KEENPROXY_PREFIX/openssl-targets"
test "$1 $2 $3" = "dgst -sha256 -verify"
test "$(cat "$4")" = 'pinned RSA key'
test "$5" = -signature
test "$(cat "$6")" = 'matching detached signature'
cmp "$7" "$FIXTURES/Packages"
case "$7" in
    */cached.Packages) exit 1 ;;
esac
''')
        self.publish()
        failed = self.run_script(INSTALLER, '--version', 'v1.2.4')
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('integrity error: Entware KeenProxy cached index signature verification failed',
                      failed.stderr)
        targets = (self.prefix / 'openssl-targets').read_text().splitlines()
        self.assertEqual(Path(targets[-1]).name, 'cached.Packages')
        actions = self.action_lines()
        self.assertIn('update', actions)
        self.assertFalse(any(action.startswith(
            ('--noaction ', 'install ')) for action in actions))
        self.assertFalse(any('.ipk' in action for action in actions))
        self.assertFalse((self.prefix / self.installed).exists())
        self.assertFalse((self.prefix / self.binary).exists())
        self.assertFalse((self.prefix / self.owner).exists())
        self.assertFalse((self.prefix / self.fresh_barrier).exists())
        self.assertFalse(self.entware_feed_path().exists())
        self.assertFalse(self.entware_key_path().exists())

    def test_entware_rejects_missing_wrong_or_competing_candidates_before_install(self):
        with self.subTest(case='signed-index-missing'):
            self.publish(version='1.2.5')
            self.assert_no_ipk_preflight('missing from the signed index')
        with self.subTest(case='signed-index-duplicate'):
            self.setUp()
            self.publish()
            entry = (self.fixtures / 'Packages').read_text()
            self.write_index(entry, entry)
            self.assert_no_ipk_preflight('ambiguous Entware opkg candidates')
        cases = (
            ('wrong-version', {'OPKG_LIST_OVERRIDE': 'keenproxy - 1.2.6-1 - fixture package'},
             'refreshed Entware opkg candidate version does not match expected'),
            ('empty-list', {'OPKG_LIST_EMPTY': '1'},
             'expected Entware package keenproxy 1.2.4-1 is missing from the refreshed feed'),
            ('competing-cached-feed', {},
             'ambiguous Entware opkg candidates for keenproxy'),
            ('duplicate-cache', {'OPKG_DUPLICATE_FEED': '1'},
             'ambiguous Entware opkg candidates for keenproxy'),
        )
        for case, env, expected in cases:
            with self.subTest(case=case):
                self.setUp()
                self.publish()
                competitor_text = 'src/gz competitor https://example.invalid/feed\n'
                if case == 'competing-cached-feed':
                    self.write('etc/opkg/competitor.conf', competitor_text)
                    cache = self.entware_cache_dir()
                    cache.mkdir(parents=True, exist_ok=True)
                    (cache / 'competitor').write_bytes(
                        (self.fixtures / 'Packages.gz').read_bytes())
                elif case == 'duplicate-cache':
                    self.write('etc/opkg/competitor.conf', competitor_text)
                self.manager_env.update(env)
                failed = self.run_script(INSTALLER, '--version', 'v1.2.4')
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn(expected, failed.stderr)
                actions = self.action_lines()
                self.assertIn('update', actions)
                self.assertFalse(any(action.startswith(
                    ('--noaction ', 'install ')) for action in actions))
                self.assertFalse(any('.ipk' in action for action in actions))
                self.assertFalse((self.prefix / self.installed).exists())
                self.assertFalse((self.prefix / self.binary).exists())
                self.assertFalse((self.prefix / self.owner).exists())
                self.assertFalse((self.prefix / self.fresh_barrier).exists())
                self.assertFalse(self.entware_feed_path().exists())
                self.assertFalse(self.entware_key_path().exists())
                if case in ('competing-cached-feed', 'duplicate-cache'):
                    self.assertEqual(
                        (self.prefix / 'etc/opkg/competitor.conf').read_text(),
                        competitor_text)

    def test_entware_migration_rechecks_candidate_after_stop_and_before_install(self):
        for case, sabotage, message in (
                ('missing-cache', 'rm -f opt/var/opkg-lists/keenproxy',
                 'Entware KeenProxy cached index is missing'),
                ('duplicate-candidate',
                 'cp opt/var/opkg-lists/keenproxy opt/var/opkg-lists/competitor',
                 'ambiguous Entware opkg candidates for keenproxy')):
            with self.subTest(case=case):
                self.setUp()
                self.old_release()
                competitor_text = 'src/gz competitor https://example.invalid/feed\n'
                if case == 'duplicate-candidate':
                    self.write('etc/opkg/competitor.conf', competitor_text)
                controller = self.prefix / self.service
                lines = controller.read_text().splitlines(keepends=True)
                updated = []
                inserted = False
                for line in lines:
                    updated.append(line)
                    if not inserted and '>> service-actions' in line:
                        indent = line[:len(line) - len(line.lstrip())]
                        updated.append(
                            f'{indent}if [ "$1" = stop ]; then {sabotage}; fi\n')
                        inserted = True
                self.assertTrue(inserted)
                controller.write_text(''.join(updated))
                controller.chmod(0o755)
                rewritten_service = controller.read_bytes()
                self.publish()
                old_binary = (self.prefix / self.binary).read_bytes()
                old_record = (self.prefix / self.record).read_bytes()
                failed = self.migrate()
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn(message, failed.stderr)
                self.assertNotIn('rollback incomplete', failed.stderr)
                self.assertNotIn('installed via', failed.stdout)
                actions = self.action_lines()
                self.assertIn('--noaction --force-overwrite install keenproxy', actions)
                self.assertNotIn('install keenproxy', actions)
                self.assertFalse(any(action.startswith('install ') for action in actions))
                self.assertFalse(any('.ipk' in action for action in actions))
                self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
                self.assertEqual((self.prefix / self.service).read_bytes(),
                                 rewritten_service)
                self.assertEqual((self.prefix / self.record).read_bytes(), old_record)
                self.assertEqual((self.prefix / self.config).read_text(),
                                 'user configuration\n')
                self.assertEqual((self.prefix / 'running').read_text(), 'original\n')
                self.assertEqual((self.prefix / 'service-actions').read_text().splitlines(),
                                 ['stop original', 'start original'])
                for path in (self.installed, self.owner, self.migration,
                             'forwarding-guard', 'var/lock/keenproxy-install.lock'):
                    self.assertFalse((self.prefix / path).exists(), path)
                self.assertFalse((self.prefix / 'var/run/keenproxy/action.lock').exists())
                self.assertFalse(self.entware_feed_path().exists())
                self.assertFalse(self.entware_key_path().exists())
                self.assertEqual(
                    list((self.prefix / 'share/keenproxy').glob('keenproxy-package.*')), [])
                if case == 'duplicate-candidate':
                    self.assertEqual(
                        (self.prefix / 'etc/opkg/competitor.conf').read_text(),
                        competitor_text)

    def test_entware_rechecks_cached_index_and_candidate_before_install(self):
        for sabotage, message in (
                ('duplicate', 'ambiguous Entware opkg candidates for keenproxy'),
                ('stale', 'Entware KeenProxy cached index is stale'),
                ('missing', 'Entware KeenProxy cached index is missing')):
            with self.subTest(mode='upgrade', sabotage=sabotage):
                self.setUp()
                self.install_entware('1.2.4')
                old_binary = (self.prefix / self.binary).read_bytes()
                self.publish(version='1.2.5')
                competitor_text = 'src/gz competitor https://example.invalid/feed\n'
                if sabotage == 'duplicate':
                    self.write('etc/opkg/competitor.conf', competitor_text)
                self.manager_env['OPKG_PREFLIGHT_SABOTAGE'] = sabotage
                before = len(self.action_lines())
                failed = self.upgrade('v1.2.5', 'v1.2.4')
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn(message, failed.stderr)
                new_actions = self.action_lines()[before:]
                self.assertIn('--noaction install keenproxy', new_actions)
                self.assertNotIn('install keenproxy', new_actions)
                self.assertFalse(any(action.startswith('install ')
                                     for action in new_actions))
                self.assertFalse(any('.ipk' in action for action in new_actions))
                if sabotage == 'duplicate':
                    after_preflight = new_actions[
                        new_actions.index('--noaction install keenproxy') + 1:]
                    self.assertIn('list', after_preflight)
                self.assertEqual((self.prefix / self.installed).read_text(),
                                 'keenproxy 1.2.4-1\n')
                self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
                self.assertEqual((self.prefix / 'running').read_text(), 'package\n')
                self.assertFalse((self.prefix / 'service-actions').exists())
                self.assertFalse((self.prefix / self.fresh_barrier).exists())
                self.assertFalse((self.prefix / 'forwarding-guard').exists())
                self.assertTrue(self.entware_feed_path().is_file())
                self.assertTrue(self.entware_key_path().is_file())
                if sabotage == 'duplicate':
                    self.assertEqual(
                        (self.prefix / 'etc/opkg/competitor.conf').read_text(),
                        competitor_text)
        with self.subTest(mode='migration', sabotage='stale'):
            self.setUp()
            self.old_release()
            old_binary = (self.prefix / self.binary).read_bytes()
            self.publish()
            self.manager_env['OPKG_PREFLIGHT_SABOTAGE'] = 'stale'
            failed = self.migrate()
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn('Entware KeenProxy cached index is stale', failed.stderr)
            actions = self.action_lines()
            self.assertIn('--noaction --force-overwrite install keenproxy', actions)
            self.assertNotIn('install keenproxy', actions)
            self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
            self.assertEqual((self.prefix / 'running').read_text(), 'original\n')
            self.assertFalse((self.prefix / 'service-actions').exists())
            self.assertFalse((self.prefix / 'forwarding-guard').exists())
            self.assertFalse((self.prefix / self.migration).exists())
            self.assertFalse((self.prefix / self.installed).exists())
            self.assertFalse((self.prefix / self.owner).exists())
            self.assertFalse(self.entware_feed_path().exists())
            self.assertFalse(self.entware_key_path().exists())

    def test_entware_rejects_opkg_update_failure_and_signature_diagnostics_before_install(self):
        cases = (
            ('exit-failure', {'OPKG_UPDATE_RC': '1',
                              'OPKG_UPDATE_DIAGNOSTIC': 'opkg_download: Failed to download Packages.gz'},
             'Entware opkg update failed (exit 1)', 'Failed to download Packages.gz'),
            ('signature-exit-zero', {'OPKG_UPDATE_DIAGNOSTIC':
                                      'Signature check failed. Remove wrong Signature file.'},
             'Entware opkg update reported a signature verification failure',
             'Remove wrong Signature file'),
            ('bad-signature-hook', {'OPKG_UPDATE_BAD_SIG': '1'},
             'Entware opkg update reported a signature verification failure',
             'Failed to decode signature'),
            ('missing-index', {'OPKG_UPDATE_MISSING_INDEX': '1',
                               'OPKG_UPDATE_DIAGNOSTIC': 'opkg_download: Failed to download Packages.gz'},
             'Entware opkg update failed (exit 1)', 'Failed to download Packages.gz'),
        )
        for label, env, expected, diagnostic in cases:
            with self.subTest(case=label):
                self.setUp()
                self.publish()
                self.manager_env.update(env)
                failed = self.run_script(INSTALLER, '--version', 'v1.2.4')
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn(expected, failed.stderr)
                self.assertIn(diagnostic, failed.stderr)
                actions = self.action_lines()
                self.assertIn('update', actions)
                self.assertFalse(any(action.startswith(
                    ('--noaction ', 'install ')) for action in actions))
                self.assertFalse(any('.ipk' in action for action in actions))
                self.assertFalse((self.prefix / self.installed).exists())
                self.assertFalse((self.prefix / self.binary).exists())
                self.assertFalse((self.prefix / self.owner).exists())
                self.assertFalse((self.prefix / self.fresh_barrier).exists())
                self.assertFalse(self.entware_feed_path().exists())
                self.assertFalse(self.entware_key_path().exists())

    def test_entware_rejects_opkg_conf_dir_before_update_or_changes(self):
        external = self.root / 'external-opkg'
        external.mkdir()
        alt = external / 'opkg.conf'
        alt.write_text('dest root /\n')
        alt_text = alt.read_text()
        with self.subTest(mode='fresh'):
            self.publish()
            self.manager_env['OPKG_CONF_DIR'] = str(external)
            failed = self.run_script(INSTALLER, '--version', 'v1.2.4')
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn('OPKG_CONF_DIR is not supported', failed.stderr)
            self.assertEqual(self.action_lines(), [])
            self.assertFalse((self.prefix / self.installed).exists())
            self.assertFalse((self.prefix / self.binary).exists())
            self.assertFalse((self.prefix / self.fresh_barrier).exists())
            self.assertFalse((self.prefix / 'var/lock/keenproxy-install.lock').exists())
            self.assertFalse(self.entware_feed_path().exists())
            self.assertFalse(self.entware_key_path().exists())
            self.assertEqual(alt.read_text(), alt_text)
        with self.subTest(mode='upgrade'):
            self.setUp()
            self.install_entware('1.2.4')
            old_binary = (self.prefix / self.binary).read_bytes()
            (self.prefix / self.config).write_text('user configuration\n')
            self.publish(version='1.2.5')
            before = len(self.action_lines())
            self.manager_env['OPKG_CONF_DIR'] = str(external)
            failed = self.upgrade('v1.2.5', 'v1.2.4')
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn('OPKG_CONF_DIR is not supported', failed.stderr)
            self.assertEqual(len(self.action_lines()), before)
            self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
            self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.4-1\n')
            self.assertEqual((self.prefix / 'running').read_text(), 'package\n')
            self.assertEqual((self.prefix / self.config).read_text(), 'user configuration\n')
            self.assertFalse((self.prefix / self.fresh_barrier).exists())
            self.assertEqual(alt.read_text(), alt_text)
        with self.subTest(mode='migrate'):
            self.setUp()
            self.old_release()
            self.publish()
            before = len(self.action_lines())
            self.manager_env['OPKG_CONF_DIR'] = str(external)
            failed = self.migrate()
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn('OPKG_CONF_DIR is not supported', failed.stderr)
            self.assertEqual(len(self.action_lines()), before)
            self.assertEqual((self.prefix / 'running').read_text(), 'original\n')
            self.assertFalse((self.prefix / 'service-actions').exists())
            self.assertFalse((self.prefix / self.migration).exists())
            self.assertFalse((self.prefix / self.installed).exists())
            self.assertFalse(self.entware_feed_path().exists())
            self.assertFalse(self.entware_key_path().exists())
            self.assertEqual(alt.read_text(), alt_text)

    def test_entware_post_install_wrong_version_rolls_back_fresh_and_retains_managed_recovery(self):
        with self.subTest(mode='fresh'):
            self.publish()
            self.manager_env['OPKG_INSTALL_WRONG_VERSION'] = '1'
            failed = self.run_script(INSTALLER, '--version', 'v1.2.4')
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn('requested package was not activated', failed.stderr)
            self.assertNotIn('rollback incomplete', failed.stderr)
            self.assertNotIn('installed via', failed.stdout)
            actions = self.action_lines()
            self.assertIn('install keenproxy', actions)
            self.assertIn('remove keenproxy', actions)
            for path in (self.installed, self.binary, self.service, self.owner,
                         self.record, self.config, 'running', self.fresh_barrier,
                         'var/lock/keenproxy-install.lock'):
                self.assertFalse((self.prefix / path).exists(), path)
            self.assertFalse((self.prefix / 'forwarding-guard').exists())
            self.assertFalse(self.entware_feed_path().exists())
            self.assertFalse(self.entware_key_path().exists())
        with self.subTest(mode='upgrade'):
            self.setUp()
            self.install_entware('1.2.4')
            (self.prefix / self.config).write_text('user configuration\n')
            self.publish(version='1.2.5')
            self.manager_env['OPKG_INSTALL_WRONG_VERSION'] = '1'
            failed = self.upgrade('v1.2.5', 'v1.2.4')
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn('requested package was not activated', failed.stderr)
            self.assertIn('rollback incomplete', failed.stderr)
            self.assertNotIn('installed via', failed.stdout)
            marker = self.prefix / self.fresh_barrier
            self.assertTrue(marker.is_file())
            work = self.retained_work(failed, marker)
            self.assertTrue((work / 'installer.pid').is_file())
            self.assertIn(f'recovery directory: {work}', failed.stderr)
            self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.5-2\n')

    def test_entware_upgrade_config_rejection_refuses_before_install(self):
        self.install_entware('1.2.4')
        (self.prefix / self.config).write_text('user configuration\n')
        old_binary = (self.prefix / self.binary).read_bytes()
        old_service = (self.prefix / self.service).read_bytes()
        old_record = (self.prefix / self.record).read_bytes()
        prior_actions = len(self.action_lines())
        self.publish(version='1.2.5', rejects_config=True)
        failed = self.upgrade('v1.2.5', 'v1.2.4')
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('rejected the retained configuration', failed.stderr)
        self.assertNotIn('rollback incomplete', failed.stderr)
        self.assertNotIn('installed via', failed.stdout)
        actions = self.action_lines()[prior_actions:]
        self.assertNotIn('install keenproxy', actions)
        self.assertFalse(any('.ipk' in action for action in actions))
        self.assertEqual((self.prefix / self.installed).read_text(), 'keenproxy 1.2.4-1\n')
        self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
        self.assertEqual((self.prefix / self.service).read_bytes(), old_service)
        self.assertEqual((self.prefix / self.record).read_bytes(), old_record)
        self.assertEqual((self.prefix / self.config).read_text(), 'user configuration\n')
        self.assertEqual((self.prefix / 'running').read_text(), 'package\n')
        self.assertFalse((self.prefix / self.fresh_barrier).exists())
        self.assertFalse((self.prefix / 'var/lock/keenproxy-install.lock').exists())
        self.assertFalse((self.prefix / 'forwarding-guard').exists())

    def test_entware_rejects_ipk_digest_mismatch_before_opkg_update_or_install(self):
        self.publish()
        ipk = self.fixtures / f'keenproxy_1.2.4-1_{self.arch}.ipk'
        ipk.write_bytes(ipk.read_bytes() + b'tampered')
        self.assert_no_ipk_preflight('SHA-256 mismatch')

    def test_entware_post_install_payload_byte_mismatch_rolls_back_fresh_and_retains_managed_recovery(self):
        for target in ('candidate', 'controller'):
            with self.subTest(mode='fresh', target=target):
                self.setUp()
                self.publish()
                tampered = self.fixtures / target
                tampered.write_bytes(tampered.read_bytes() + b'\n# tampered\n')
                failed = self.run_script(INSTALLER, '--version', 'v1.2.4')
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn('requested package was not activated', failed.stderr)
                self.assertNotIn('rollback incomplete', failed.stderr)
                self.assertNotIn('installed via', failed.stdout)
                actions = self.action_lines()
                self.assertIn('install keenproxy', actions)
                self.assertIn('remove keenproxy', actions)
                self.assertFalse(any('.ipk' in action for action in actions))
                for path in (self.installed, self.binary, self.service, self.owner,
                             self.record, self.config, 'running', self.fresh_barrier,
                             'var/lock/keenproxy-install.lock'):
                    self.assertFalse((self.prefix / path).exists(), path)
                self.assertFalse((self.prefix / 'forwarding-guard').exists())
                self.assertFalse(self.entware_feed_path().exists())
                self.assertFalse(self.entware_key_path().exists())
            with self.subTest(mode='upgrade', target=target):
                self.setUp()
                self.install_entware('1.2.4')
                (self.prefix / self.config).write_text('user configuration\n')
                prior_actions = len(self.action_lines())
                self.publish(version='1.2.5')
                tampered = self.fixtures / target
                tampered.write_bytes(tampered.read_bytes() + b'\n# tampered\n')
                failed = self.upgrade('v1.2.5', 'v1.2.4')
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn('requested package was not activated', failed.stderr)
                self.assertIn('rollback incomplete', failed.stderr)
                self.assertNotIn('installed via', failed.stdout)
                actions = self.action_lines()[prior_actions:]
                self.assertIn('install keenproxy', actions)
                self.assertFalse(any('.ipk' in action for action in actions))
                marker = self.prefix / self.fresh_barrier
                self.assertTrue(marker.is_file())
                work = self.retained_work(failed, marker)
                self.assertTrue((work / 'installer.pid').is_file())
                self.assertIn(f'recovery directory: {work}', failed.stderr)
                self.assertEqual((self.prefix / self.config).read_text(), 'user configuration\n')

    def test_stock_opkg_rejects_force_checksum_option_before_update_and_publication(self):
        cases = (
            ('entware-main-bare', 'entware', 'etc/opkg.conf', 'append',
             'option force_checksum\n'),
            ('entware-main-value', 'entware', 'etc/opkg.conf', 'append',
             'option force_checksum 0\n'),
            ('entware-extra', 'entware', 'etc/opkg/distfeeds.conf', 'write',
             'src/gz base https://example.invalid/base\noption force_checksum false\n'),
            ('openwrt-main', 'openwrt', 'etc/opkg.conf', 'append',
             'option force_checksum\n'),
            ('openwrt-extra', 'openwrt', 'etc/opkg/customfeeds.conf', 'write',
             'option force_checksum 1\n'),
        )
        for label, platform, rel, action, text in cases:
            with self.subTest(case=label):
                self.setUp()
                if platform == 'openwrt':
                    self.native(clean=True, stock_var=True)
                self.publish()
                path = self.prefix / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                if action == 'append':
                    path.write_text(path.read_text() + text)
                else:
                    path.write_text(text)
                line_number = next(
                    index for index, line_text in enumerate(
                        path.read_text().splitlines(), 1)
                    if line_text.split()[:2] == ['option', 'force_checksum'])
                watched = {
                    conf: conf.read_bytes()
                    for conf in [self.prefix / 'etc/opkg.conf',
                                 *sorted((self.prefix / 'etc/opkg').glob('*.conf'))]
                    if conf.exists()
                }
                failed = self.run_script(INSTALLER, '--version', 'v1.2.4')
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn('integrity error:', failed.stderr)
                self.assertIn('option force_checksum', failed.stderr)
                self.assertIn(f'{path}:{line_number}', failed.stderr)
                self.assertEqual(self.action_lines(), [])
                self.assertFalse((self.prefix / 'etc/opkg/keenproxy.conf').exists())
                self.assertFalse((self.prefix / self.installed).exists())
                self.assertFalse((self.prefix / self.binary).exists())
                self.assertFalse((self.prefix / self.fresh_barrier).exists())
                self.assertFalse((self.prefix / 'var/lock/keenproxy-install.lock').exists())
                if platform == 'openwrt':
                    self.assertFalse((self.prefix / 'etc/opkg/keys').exists())
                    self.assertFalse((self.prefix / 'native-refreshed').exists())
                else:
                    self.assertFalse(self.entware_key_path().exists())
                for conf, content in watched.items():
                    self.assertEqual(conf.read_bytes(), content)

    def test_stock_opkg_rejects_offline_root_env_and_unsafe_config_options(self):
        for platform in ('entware', 'openwrt'):
            with self.subTest(case=f'{platform}-env-offline-root'):
                self.setUp()
                if platform == 'openwrt':
                    self.native(clean=True, stock_var=True)
                self.publish()
                self.manager_env['OFFLINE_ROOT'] = str(self.root / 'offline-root')
                failed = self.run_script(INSTALLER, '--version', 'v1.2.4')
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn('OFFLINE_ROOT is not supported', failed.stderr)
                self.assertEqual(self.action_lines(), [])
                self.assertFalse((self.prefix / 'etc/opkg/keenproxy.conf').exists())
                self.assertFalse((self.prefix / self.installed).exists())
                self.assertFalse((self.prefix / self.binary).exists())
                self.assertFalse((self.prefix / self.fresh_barrier).exists())
                self.assertFalse((self.prefix / 'var/lock/keenproxy-install.lock').exists())
                if platform == 'openwrt':
                    self.assertFalse((self.prefix / 'etc/opkg/keys').exists())
                    self.assertFalse((self.prefix / 'native-refreshed').exists())
                else:
                    self.assertFalse(self.entware_key_path().exists())
        cases = (
            ('entware-offline-root-main', 'entware', 'etc/opkg.conf', 'append',
             'option offline_root /tmp/offline\n', 'option offline_root',
             'redirect package paths'),
            ('entware-offline-root-extra', 'entware', 'etc/opkg/distfeeds.conf',
             'write', 'src/gz base https://example.invalid/base\n'
             'option offline_root /tmp/offline\n', 'option offline_root',
             'redirect package paths'),
            ('openwrt-offline-root-main', 'openwrt', 'etc/opkg.conf', 'append',
             'option offline_root /tmp/offline\n', 'option offline_root',
             'redirect package paths'),
            ('openwrt-offline-root-extra', 'openwrt',
             'etc/opkg/customfeeds.conf', 'write',
             'option offline_root /tmp/offline\n', 'option offline_root',
             'redirect package paths'),
            ('entware-no-check-certificate-main', 'entware', 'etc/opkg.conf',
             'append', 'option no_check_certificate\n',
             'option no_check_certificate', 'disable TLS certificate checks'),
            ('entware-no-check-certificate-extra', 'entware',
             'etc/opkg/distfeeds.conf', 'write',
             'option no_check_certificate 1\n', 'option no_check_certificate',
             'disable TLS certificate checks'),
            ('openwrt-no-check-certificate-main', 'openwrt', 'etc/opkg.conf',
             'append', 'option no_check_certificate\n',
             'option no_check_certificate', 'disable TLS certificate checks'),
            ('openwrt-no-check-certificate-extra', 'openwrt',
             'etc/opkg/customfeeds.conf', 'write',
             'option no_check_certificate 0\n', 'option no_check_certificate',
             'disable TLS certificate checks'),
        )
        for label, platform, rel, action, text, token, reason in cases:
            with self.subTest(case=label):
                self.assert_stock_opkg_config_option_rejected(
                    platform, rel, action, text, token, reason)

    def test_stock_opkg_candidate_architecture_must_match_platform(self):
        with self.subTest(platform='entware'):
            self.setUp()
            self.manager_env['OPKG_ARCHITECTURES'] = (
                'arch all 100\narch aarch64_cortex-a53 160')
            self.publish(arch='aarch64_cortex-a53')
            self.assert_no_ipk_preflight('is not a shipped Entware architecture')
        with self.subTest(platform='openwrt'):
            self.setUp()
            self.native(clean=True, stock_var=True)
            self.manager_env['OPKG_ARCHITECTURES'] = (
                'arch all 100\narch aarch64-3.10 160')
            self.publish(arch='aarch64-3.10')
            failed = self.run_script(INSTALLER, '--version', 'v1.2.4')
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn('integrity error:', failed.stderr)
            self.assertIn('is not a shipped OpenWrt architecture', failed.stderr)
            actions = self.action_lines()
            self.assertFalse(any(action.startswith(
                ('--noaction ', 'install ', 'update')) for action in actions))
            self.assertFalse(any('.ipk' in action for action in actions))
            self.assertFalse((self.prefix / 'etc/opkg/keenproxy.conf').exists())
            self.assertFalse((self.prefix / 'etc/opkg/keys').exists())
            self.assertFalse((self.prefix / self.installed).exists())
            self.assertFalse((self.prefix / self.binary).exists())
            self.assertFalse((self.prefix / self.fresh_barrier).exists())
            self.assertFalse((self.prefix / 'native-refreshed').exists())
            self.assertFalse((self.prefix / 'var/lock/keenproxy-install.lock').exists())

    def test_entware_stock_opkg_config_validation_rejects_aliases_lists_and_symlinks(self):
        canonical = self.entware_feed_text().strip()
        cases = (
            ('main duplicate canonical',
             {'etc/opkg.conf': ('append', canonical + '\n')},
             'require single canonical src/gz keenproxy'),
            ('extra duplicate source',
             {'etc/opkg/distfeeds.conf': ('write',
                                          'src/gz keenproxy https://example.invalid/feed\n')},
             'require single canonical src/gz keenproxy'),
            ('extra lists_dir',
             {'etc/opkg/distfeeds.conf': ('write',
                                          'lists_dir ext /opt/var/opkg-lists\n')},
             'unsupported Entware opkg lists_dir'),
            ('relative lists_dir',
             {'etc/opkg.conf': ('write',
                                'dest root /\nlists_dir ext opt/var/opkg-lists\n')},
             'unsupported Entware opkg lists_dir configuration'),
            ('duplicate lists_dir',
             {'etc/opkg.conf': ('append', 'lists_dir ext /opt/other\n')},
             'unsupported Entware opkg lists_dir configuration'),
            ('missing lists_dir',
             {'etc/opkg.conf': ('write',
                                'dest root /\narch all 100\narch aarch64-3.10 160\n')},
             'unsupported Entware opkg lists_dir configuration'),
        )
        for label, files, message in cases:
            with self.subTest(case=label):
                self.setUp()
                self.publish()
                watched = {}
                for rel, (action, text) in files.items():
                    path = self.prefix / rel
                    path.parent.mkdir(parents=True, exist_ok=True)
                    if action == 'append':
                        path.write_text(path.read_text() + text)
                    else:
                        path.write_text(text)
                    watched[path] = path.read_bytes()
                failed = self.run_script(INSTALLER, '--version', 'v1.2.4')
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn(message, failed.stderr)
                self.assertEqual(self.action_lines(), [])
                self.assertFalse((self.prefix / self.installed).exists())
                self.assertFalse((self.prefix / self.binary).exists())
                self.assertFalse((self.prefix / self.fresh_barrier).exists())
                self.assertFalse(self.entware_feed_path().exists())
                self.assertFalse(self.entware_key_path().exists())
                for path, content in watched.items():
                    self.assertEqual(path.read_bytes(), content)
        with self.subTest(case='feed-symlink'):
            self.setUp()
            self.publish()
            outside = self.root / 'outside'
            outside.mkdir()
            outside_feed = outside / 'feed.conf'
            outside_feed.write_text(canonical + '\n')
            feed = self.entware_feed_path()
            feed.parent.mkdir(parents=True, exist_ok=True)
            feed.symlink_to(outside_feed)
            failed = self.run_script(INSTALLER, '--version', 'v1.2.4')
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn('unsupported Entware opkg configuration file', failed.stderr)
            self.assertEqual(self.action_lines(), [])
            self.assertTrue(feed.is_symlink())
            self.assertEqual(outside_feed.read_text(), canonical + '\n')
            self.assertFalse((self.prefix / self.installed).exists())
            self.assertFalse((self.prefix / self.binary).exists())
            self.assertFalse(self.entware_key_path().exists())
        with self.subTest(case='cache-symlink'):
            self.setUp()
            self.publish()
            outside = self.root / 'outside-cache'
            outside.mkdir()
            cache = self.entware_cache_dir()
            cache.parent.mkdir(parents=True, exist_ok=True)
            cache.symlink_to(outside)
            failed = self.run_script(INSTALLER, '--version', 'v1.2.4')
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn('unsafe Entware opkg cache path', failed.stderr)
            self.assertEqual(self.action_lines(), [])
            self.assertTrue(cache.is_symlink())
            self.assertFalse(list(outside.iterdir()))
            self.assertFalse((self.prefix / self.installed).exists())
            self.assertFalse((self.prefix / self.binary).exists())
            self.assertFalse(self.entware_feed_path().exists())
            self.assertFalse(self.entware_key_path().exists())

    def test_entware_newer_same_feed_migration_requires_newer_signed_index_and_cache(self):
        with self.subTest(case='accept-newer'):
            self.setUp()
            self.old_release()
            self.publish(version='1.2.4')
            newer = self.newer_fixture_copy('1.2.5')
            old_binary = (self.prefix / self.binary).read_bytes()
            self.manager_env.update(
                OPKG_INSTALL_VERSION='1.2.5-1',
                OPKG_NEWER_FIXTURES=str(newer),
                OPKG_NEWER_CACHE_MODE='newer')
            result = self.migrate()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('installed via opkg', result.stdout)
            self.assertEqual((self.prefix / self.installed).read_text(),
                             'keenproxy 1.2.5-1\n')
            self.assertEqual((self.prefix / self.record).read_text(),
                             'current v1.2.5\nvariant full\n')
            self.assertEqual((self.prefix / self.owner).read_text(), 'keenproxy\n')
            self.assertEqual((self.prefix / self.binary).read_bytes(),
                             (newer / 'candidate').read_bytes())
            self.assertNotEqual((self.prefix / self.binary).read_bytes(), old_binary)
            self.assertEqual((self.prefix / self.config).read_text(), 'user configuration\n')
            self.assertEqual((self.prefix / 'running').read_text(), 'package\n')
            self.assertEqual((self.prefix / 'service-actions').read_text().splitlines(),
                             ['stop original', 'start package'])
            self.assertEqual((self.entware_cache_dir() / 'keenproxy').read_bytes(),
                             (newer / 'Packages.gz').read_bytes())
            self.assertEqual(self.entware_feed_path().read_text(), self.entware_feed_text())
            self.assertEqual(self.entware_key_path().read_bytes(),
                             (newer / 'keenproxy.pem').read_bytes())
            self.assertFalse((self.prefix / self.migration).exists())
            self.assertFalse((self.prefix / 'forwarding-guard').exists())
            self.assertFalse(any('.ipk' in action for action in self.action_lines()))
        for case in ('stale-cache', 'bad-newer-signature', 'bad-newer-ipk-digest',
                     'newer-payload-mismatch'):
            with self.subTest(case=case):
                self.setUp()
                self.old_release()
                self.publish(version='1.2.4')
                newer = self.newer_fixture_copy('1.2.5')
                if case == 'bad-newer-signature':
                    (newer / 'Packages.rsa').write_text('bad signature\n')
                elif case == 'bad-newer-ipk-digest':
                    newer_ipk = newer / f'keenproxy_1.2.5-1_{self.arch}.ipk'
                    newer_ipk.write_bytes(newer_ipk.read_bytes() + b'tampered')
                elif case == 'newer-payload-mismatch':
                    newer_bin = newer / 'candidate'
                    newer_bin.write_bytes(newer_bin.read_bytes() + b'\n# tampered\n')
                old_binary = (self.prefix / self.binary).read_bytes()
                old_service = (self.prefix / self.service).read_bytes()
                old_record = (self.prefix / self.record).read_bytes()
                self.manager_env.update(
                    OPKG_INSTALL_VERSION='1.2.5-1',
                    OPKG_NEWER_FIXTURES=str(newer),
                    OPKG_NEWER_CACHE_MODE='keep' if case == 'stale-cache' else 'newer')
                failed = self.migrate()
                self.assertNotEqual(failed.returncode, 0)
                if case == 'stale-cache':
                    self.assertIn('Entware KeenProxy cached index is stale or differs',
                                  failed.stderr)
                elif case == 'bad-newer-signature':
                    self.assertIn('Entware index signature verification failed for the '
                                  'installed release', failed.stderr)
                elif case == 'bad-newer-ipk-digest':
                    self.assertIn('SHA-256 mismatch', failed.stderr)
                else:
                    self.assertIn('requested package was not activated', failed.stderr)
                self.assertNotIn('rollback incomplete', failed.stderr)
                self.assertNotIn('installed via', failed.stdout)
                self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
                self.assertEqual((self.prefix / self.service).read_bytes(), old_service)
                self.assertEqual((self.prefix / self.record).read_bytes(), old_record)
                self.assertEqual((self.prefix / self.config).read_text(),
                                 'user configuration\n')
                self.assertEqual((self.prefix / 'running').read_text(), 'original\n')
                self.assertEqual((self.prefix / 'service-actions').read_text().splitlines(),
                                 ['stop original', 'start original'])
                self.assertFalse((self.prefix / self.installed).exists())
                self.assertFalse((self.prefix / self.owner).exists())
                self.assertFalse((self.prefix / self.migration).exists())
                self.assertFalse((self.prefix / 'forwarding-guard').exists())
                self.assertFalse(self.entware_feed_path().exists())
                self.assertFalse(self.entware_key_path().exists())

    def test_migrate_rejects_contradictory_full_expect_with_lite_before_network(self):
        self.old_release()
        self.publish()
        self.command('curl', 'touch "$KEENPROXY_PREFIX/network-used"; exit 99')
        old_binary = (self.prefix / self.binary).read_bytes()
        old_record = (self.prefix / self.record).read_bytes()
        result = self.run_script(
            INSTALLER, '--migrate', '--version', 'v1.2.4',
            '--expect-current', 'v1.2.3', '--expect-variant', 'full', '--lite')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('--expect-variant full contradicts --lite', result.stderr)
        self.assertFalse((self.prefix / 'network-used').exists())
        self.assertEqual((self.prefix / self.binary).read_bytes(), old_binary)
        self.assertEqual((self.prefix / self.record).read_bytes(), old_record)
        self.assertEqual((self.prefix / 'running').read_text(), 'original\n')
        self.assertFalse((self.prefix / 'service-actions').exists())
        self.assertFalse((self.prefix / self.migration).exists())
        self.assertFalse((self.prefix / self.installed).exists())
        self.assertFalse((self.prefix / 'var/lock/keenproxy-install.lock').exists())
        self.assertEqual(
            list((self.prefix / 'share/keenproxy').glob('keenproxy-package.*')), [])

    def test_migrate_preserves_inferred_lite_with_and_without_lite_flag(self):
        for extra in ((), ('--lite',)):
            with self.subTest(extra=extra):
                self.setUp()
                self.old_release()
                self.write(self.record, 'current v1.2.3\nprevious v1.2.2\nvariant lite\n')
                self.publish(package='keenproxy-lite')
                result = self.run_script(
                    INSTALLER, '--migrate', '--version', 'v1.2.4',
                    '--expect-current', 'v1.2.3', '--expect-variant', 'lite', *extra)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual((self.prefix / self.owner).read_text(), 'keenproxy-lite\n')
                self.assertEqual((self.prefix / self.record).read_text(),
                                 'current v1.2.4\nvariant lite\n')
                self.assertIn(b'# packaged lite binary\n',
                              (self.prefix / self.binary).read_bytes())
                self.assertNotIn('keenproxy 1.2.4-1', (self.prefix / self.installed).read_text())

    def assert_guard_preserved_failure(self, result, expected_error, guard_present,
                                       guard_absent):
        work_marker = self.prefix / self.migration
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(expected_error, result.stderr)
        self.assertIn('forwarding guard remains active', result.stderr)
        self.assertFalse((self.prefix / 'service-actions').exists())
        self.assertEqual((self.prefix / 'running').read_text(), 'original\n')
        self.assertTrue((self.prefix / guard_present).exists())
        self.assertFalse((self.prefix / guard_absent).exists())
        self.assertTrue(work_marker.is_file())
        work = Path(work_marker.read_text().strip())
        self.assertTrue(work.is_dir())
        self.assertTrue((work / 'installer.pid').is_file())
        self.assertIn(f'recovery directory: {work}', result.stderr)
        self.assertFalse(self.entware_feed_path().exists())
        self.assertFalse(self.entware_key_path().exists())
        self.assertFalse((self.prefix / 'var/lock/keenproxy-install.lock').exists())
        self.assertFalse((self.prefix / 'var/run/keenproxy/action.lock').exists())

    def test_migrate_ipv4_guard_insert_failure_after_rule_preserves_marker_work(self):
        self.old_release()
        self.publish()
        self.manager_env['FAIL_GUARD_INSERT_AFTER'] = 'iptables'
        failed = self.migrate()
        self.assert_guard_preserved_failure(
            failed, 'could not guard IPv4 forwarding; service left unchanged',
            'forwarding-guard', 'forwarding-guard6')

    def test_migrate_ipv6_guard_insert_failure_after_rule_preserves_marker_work(self):
        self.old_release()
        self.publish()
        self.manager_env['FAIL_GUARD_INSERT_AFTER'] = 'ip6tables'
        failed = self.migrate(ipv6_forwarding=True)
        self.assert_guard_preserved_failure(
            failed, 'could not guard IPv6 forwarding; service left unchanged',
            'forwarding-guard6', 'forwarding-guard')

    def test_migrate_ipv4_guard_term_after_insert_preserves_rule_and_work(self):
        self.old_release()
        self.publish()
        self.manager_env['TERM_AFTER_GUARD_INSERT'] = 'iptables'
        failed = self.migrate()
        self.assert_guard_preserved_failure(
            failed, 'forwarding guard remains active',
            'forwarding-guard', 'forwarding-guard6')

    def test_migrate_ipv6_guard_term_after_insert_preserves_rule_and_work(self):
        self.old_release()
        self.publish()
        self.manager_env['TERM_AFTER_GUARD_INSERT'] = 'ip6tables'
        failed = self.migrate(ipv6_forwarding=True)
        self.assert_guard_preserved_failure(
            failed, 'forwarding guard remains active',
            'forwarding-guard6', 'forwarding-guard')

    def test_migrate_clean_guard_setup_failure_cleans_marker_and_work(self):
        for family, extra in (('iptables', False), ('ip6tables', True)):
            with self.subTest(family=family):
                self.setUp()
                self.old_release()
                self.publish()
                self.manager_env['FAIL_GUARD_INSERT_BEFORE'] = family
                failed = self.migrate(ipv6_forwarding=extra)
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn('could not guard', failed.stderr)
                self.assertIn('service left unchanged', failed.stderr)
                self.assertNotIn('forwarding guard remains active', failed.stderr)
                self.assertNotIn('cannot verify that forwarding guards are absent',
                                 failed.stderr)
                self.assertFalse((self.prefix / 'service-actions').exists())
                self.assertEqual((self.prefix / 'running').read_text(), 'original\n')
                self.assertFalse((self.prefix / 'forwarding-guard').exists())
                self.assertFalse((self.prefix / 'forwarding-guard6').exists())
                self.assertFalse((self.prefix / self.migration).exists())
                self.assertFalse((self.prefix / 'var/lock/keenproxy-install.lock').exists())
                self.assertEqual(
                    list((self.prefix / 'share/keenproxy').glob('keenproxy-package.*')), [])
                self.assertFalse(self.entware_feed_path().exists())
                self.assertFalse(self.entware_key_path().exists())

    def assert_uncertain_guard_preserved(self, failed, expected_error):
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn(expected_error, failed.stderr)
        self.assertIn('cannot verify that forwarding guards are absent', failed.stderr)
        self.assertFalse((self.prefix / 'service-actions').exists())
        self.assertEqual((self.prefix / 'running').read_text(), 'original\n')
        self.assertFalse((self.prefix / 'forwarding-guard').exists())
        self.assertFalse((self.prefix / 'forwarding-guard6').exists())
        marker = self.prefix / self.migration
        self.assertTrue(marker.is_file())
        work = Path(marker.read_text().strip())
        self.assertTrue(work.is_dir())
        self.assertTrue((work / 'installer.pid').is_file())
        self.assertIn(f'recovery directory: {work}', failed.stderr)

    def test_migrate_uncertain_lifecycle_guard_probe_preserves_marker_work(self):
        self.old_release()
        self.publish()
        self.manager_env['FAIL_GUARD_PROBE'] = 'iptables'
        failed = self.migrate()
        self.assert_uncertain_guard_preserved(
            failed, 'cannot verify the package forwarding guard')

    def test_migrate_uncertain_hold_forwarding_probe_preserves_marker_work(self):
        self.old_release()
        self.publish()
        self.manager_env['FAIL_GUARD_C_PROBE'] = 'iptables'
        failed = self.migrate()
        self.assert_uncertain_guard_preserved(
            failed,
            'cannot verify the IPv4 forwarding guard; repair the firewall tools before migrating')

    def test_migrate_rollback_guard_failure_reports_rollback_and_guard_diagnostics(self):
        self.old_release()
        self.publish()
        self.manager_env.update(FAIL_PACKAGE_INSTALL='1', FAIL_GUARD_DELETE='iptables')
        failed = self.migrate()
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('rollback incomplete', failed.stderr)
        self.assertIn('forwarding guard remains active', failed.stderr)
        self.assertIn('recovery directory:', failed.stderr)
        self.assertEqual((self.prefix / 'running').read_text(), 'original\n')
        self.assertTrue((self.prefix / 'forwarding-guard').exists())
        marker = self.prefix / self.migration
        self.assertTrue(marker.is_file())
        work = Path(marker.read_text().strip())
        self.assertTrue(work.is_dir())
        self.assertIn(f'recovery directory: {work}', failed.stderr)


if __name__ == '__main__':
    unittest.main()

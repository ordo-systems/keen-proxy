"""Native release transactions against an isolated OpenWrt filesystem."""
import fcntl
import os
import select
import shlex
import shutil
import subprocess
import unittest

from test_bootstrap import BootstrapFixture, ROOT


class NativeFixture(BootstrapFixture):
    prefix_name = 'openwrt'

    def setUp(self):
        super().setUp()
        self.env['KEENPROXY_PLATFORM'] = 'openwrt'
        (self.prefix / 'etc/init.d/rc.unslung').unlink()
        for directory in ('usr/bin', 'usr/sbin', 'usr/share/keenproxy', 'etc/rc.d'):
            (self.prefix / directory).mkdir(parents=True, exist_ok=True)
        (self.prefix / 'etc/opkg.conf').write_text('option check_signature\n')
        (self.prefix / 'etc/openwrt_release').write_text("DISTRIB_ID='OpenWrt'\n")
        self.executable(self.prefix / 'sbin/procd', 'exit 0')
        for name in ('iptables', 'iptables-restore', 'ip6tables'):
            self.executable(self.prefix / 'usr/sbin' / name, 'exit 0')
        self.executable(self.prefix / 'usr/sbin/nft', '''
case "$*" in 'list tables') exit 0 ;; *) exit 1 ;; esac
''')
        # rc.common is an external OpenWrt boundary, not an alternative installer.
        self.executable(self.prefix / 'etc/rc.common', '''
service=$1
shift
[ "$service" = "$KEENPROXY_PREFIX/etc/init.d/keenproxy" ] || exit 91
printf '%s %s\\n' "$service" "$*" >> "$KEENPROXY_PREFIX/actions"
. "$service"
case "$1" in
    enabled) test -f "$KEENPROXY_PREFIX/enabled" ;;
    enable) touch "$KEENPROXY_PREFIX/enabled" ;;
    disable) rm -f "$KEENPROXY_PREFIX/enabled" ;;
    *) native_action "$1" ;;
esac
''')
        self.command('grep', '''
case "$*" in
    *'/proc/cpuinfo'*) [ "${SSE2:-1}" = 1 ]; exit ;;
    *) exec /usr/bin/grep "$@" ;;
esac''')

    @property
    def binary(self):
        return self.prefix / 'usr/bin/keenproxy'

    @property
    def service(self):
        return self.prefix / 'etc/init.d/keenproxy'

    @property
    def release_record(self):
        return self.prefix / 'usr/share/keenproxy/release'

    def release(self, tag, **kwargs):
        binary = super().release(tag, **kwargs)
        self.executable(binary.parent / 'keenproxy.openwrt', '''# KeenProxy OpenWrt service
native_action() {
    state="$KEENPROXY_PREFIX/running"
    case "$1" in
        start) "$KEENPROXY_PREFIX/usr/bin/keenproxy" --fixture-start && touch "$state" ;;
        check|status|running) test -f "$state" ;;
        stop) [ ! -f "$KEENPROXY_PREFIX/fail-stop" ] || return 1
              rm -f "$state" ;;
        *) return 2 ;;
    esac
}''')
        self.write_checksums(binary.parent)
        return binary

    def assert_clean(self):
        self.assertFalse((self.prefix / 'var/lock/keenproxy-install.lock').exists())
        self.assertFalse((self.prefix / 'var/run/keenproxy/action.lock').exists())
        self.assertEqual(list((self.prefix / 'usr/share/keenproxy').glob('keenproxy-release.*')), [])

    def assert_installed(self, binary, current='v1.2.3', previous=''):
        self.assertEqual(self.binary.read_bytes(), binary.read_bytes())
        self.assertEqual(self.release_record.read_text(),
                         f'current {current}\nprevious {previous}\nvariant full\n')
        self.assertTrue((self.prefix / 'running').exists())
        self.assert_clean()


class OpenWrtTest(NativeFixture):
    def test_interrupted_install_recovers_with_one_owner(self):
        self.assert_interrupted_install_recovers('usr/share/keenproxy')

    def test_incompatible_controller_delegates_before_touching_service(self):
        first = self.release('v1.2.3')
        self.assert_panel_access(self.install())
        actions = (self.prefix / 'actions').read_bytes()
        folder = self.release('v0.10.2').parent
        (folder / 'keenproxy.openwrt').write_text('# Different controller format\n')
        (folder / 'bootstrap.sh').write_text('''
set -eu
test "$KEENPROXY_PLATFORM" = openwrt
test "$*" = '--version v0.10.2 --expect-current v1.2.3'
touch "$KEENPROXY_PREFIX/fallback"
''')
        self.write_checksums(folder)
        result = self.install('--version', 'v0.10.2', '--expect-current', 'v1.2.3')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.prefix / 'fallback').exists())
        self.assertEqual((self.prefix / 'actions').read_bytes(), actions)
        self.assert_installed(first)

    def test_install_update_downgrade_uninstall_preserves_config_and_token(self):
        first = self.release('v1.2.3')
        self.assert_panel_access(self.install())
        self.assert_installed(first)
        self.assertTrue((self.prefix / 'enabled').exists())
        self.assertFalse((self.prefix / 'bin/keenproxy').exists())
        self.assertIn('br-lan', self.config.read_text())
        self.assertIn(f'token_file: {self.config.with_name("token")}', self.config.read_text())
        self.config.write_text('schema_version: 1\n# operator configuration\n')
        token = self.config.with_name('token')
        token.write_text('private token\n')
        second = self.release('v1.2.4')
        self.assertEqual(self.install('--version', 'v1.2.4', '--expect-current', 'v1.2.3').returncode, 0)
        self.assert_installed(second, 'v1.2.4', 'v1.2.3')
        self.assertEqual(self.install('--version', 'v1.2.3', '--expect-current', 'v1.2.4').returncode, 0)
        self.assert_installed(first, 'v1.2.3', 'v1.2.4')
        before = self.requests.read_bytes()
        self.command('curl', 'echo attempted >> "$REQUESTS"; exit 6')
        for _ in range(2):
            result = self.install_without_system_flock('--uninstall', packaged='usr/bin/flock')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(self.binary.exists())
            self.assertFalse(self.service.exists())
            self.assertFalse(self.release_record.exists())
            self.assertFalse((self.prefix / 'enabled').exists())
            self.assert_clean()
        self.assertEqual(before, self.requests.read_bytes())
        self.assertEqual(token.read_text(), 'private token\n')
        self.assertEqual(self.config.read_text(), 'schema_version: 1\n# operator configuration\n')

    def test_failed_start_restores_release_running_and_autostart_state(self):
        first = self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        self.release('v1.2.4', start=False)
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                flag = self.prefix / 'enabled'
                if enabled:
                    flag.touch()
                else:
                    flag.unlink(missing_ok=True)
                result = self.install('--version', 'v1.2.4')
                self.assertNotEqual(result.returncode, 0)
                self.assert_installed(first)
                self.assertEqual(flag.exists(), enabled)

    def test_disabled_autostart_stays_disabled_on_successful_update(self):
        self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        (self.prefix / 'enabled').unlink()
        self.release('v1.2.4')
        result = self.install('--version', 'v1.2.4')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.prefix / 'enabled').exists())

    def test_autoload_marker_does_not_change_native_updates(self):
        self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        self.config.with_name('config.yaml.autoload-guard').touch()
        candidate = self.release('v1.2.4')
        script = candidate.read_text()
        shebang = '#!/bin/sh\n'
        self.assertTrue(script.startswith(shebang))
        handler = (
            'if [ "$1" = -autoload-update-guard ]; then\n'
            '    touch "$KEENPROXY_PREFIX/autoload-ran"\n'
            '    exit 0\n'
            'fi\n'
        )
        candidate.write_text(shebang + handler + script[len(shebang):])
        self.write_checksums(candidate.parent)

        result = self.install('--version', 'v1.2.4')

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.prefix / 'autoload-ran').exists())
        self.assert_installed(candidate, 'v1.2.4', 'v1.2.3')

    def test_missing_and_corrupt_native_asset_fail_before_replacement(self):
        first = self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        candidate = self.release('v1.2.4')
        service = candidate.parent / 'keenproxy.openwrt'
        service.write_text('corrupt download')
        before = (self.prefix / 'actions').read_bytes()
        result = self.install('--version', 'v1.2.4')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('SHA256', result.stderr)
        service.unlink()
        self.write_checksums(candidate.parent)
        result = self.install('--version', 'v1.2.4')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.prefix / 'actions').read_bytes(), before)
        self.assert_installed(first)

    def test_native_prerequisites_are_required(self):
        self.release('v1.2.3')
        for name in ('etc/openwrt_release', 'sbin/procd', 'etc/rc.common'):
            with self.subTest(name=name):
                path = self.prefix / name
                saved = path.with_name(path.name + '.saved')
                path.rename(saved)
                try:
                    self.assertNotEqual(self.install().returncode, 0)
                    self.assertFalse(self.binary.exists())
                finally:
                    saved.rename(path)

    def test_native_identity_and_linked_prerequisites_are_rejected(self):
        self.release('v1.2.3')
        identity = self.prefix / 'etc/openwrt_release'
        identity.write_text("DISTRIB_ID='OtherOS'\n")
        result = self.install()
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertFalse(self.binary.exists())
        identity.write_text("DISTRIB_ID='OpenWrt'\n")
        for name in ('etc/openwrt_release', 'sbin/procd', 'etc/rc.common'):
            with self.subTest(name=name):
                path = self.prefix / name
                saved = path.with_name(path.name + '.saved')
                path.rename(saved)
                path.symlink_to(saved)
                try:
                    self.assertNotEqual(self.install().returncode, 0)
                    self.assertFalse(self.binary.exists())
                finally:
                    path.unlink()
                    saved.rename(path)

    def test_prerequisite_directories_fail_before_download(self):
        self.release('v1.2.3')
        for name in ('sbin/procd', 'etc/rc.common'):
            with self.subTest(name=name):
                path = self.prefix / name
                saved = path.with_name(path.name + '.saved')
                path.rename(saved)
                path.mkdir()
                try:
                    result = self.install()
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(self.requests.exists())
                    self.assertFalse(self.binary.exists())
                finally:
                    path.rmdir()
                    saved.rename(path)

    def test_foreign_and_symlink_service_are_never_replaced(self):
        self.release('v1.2.3')
        self.service.write_text('# operator service\n')
        result = self.install()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.service.read_text(), '# operator service\n')
        self.assertFalse(self.config.exists())
        self.service.unlink()
        target = self.root / 'foreign'
        target.write_text('# KeenProxy OpenWrt service\n')
        self.service.symlink_to(target)
        self.assertNotEqual(self.install().returncode, 0)
        self.assertTrue(self.service.is_symlink())
        self.assertFalse(self.binary.exists())

    def test_stop_failure_never_replaces_or_removes_running_release(self):
        first = self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        self.release('v1.2.4')
        (self.prefix / 'fail-stop').touch()
        for args in (('--version', 'v1.2.4'), ('--uninstall',)):
            result = self.install(*args)
            self.assertNotEqual(result.returncode, 0)
            self.assert_installed(first)
            self.assertTrue((self.prefix / 'enabled').exists())

    def test_failed_uninstall_restores_payload_and_autostart(self):
        first = self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        self.command('rm', '''
for path in "$@"; do
    [ "$path" != "$KEENPROXY_PREFIX/etc/init.d/keenproxy" ] || exit 1
done
exec /bin/rm "$@"''')
        result = self.bootstrap('--uninstall')
        self.assertNotEqual(result.returncode, 0)
        self.assert_installed(first)
        self.assertTrue((self.prefix / 'enabled').exists())

    def test_uninstall_retries_retained_guard_after_failed_deletion(self):
        first = self.release('v1.2.3')
        self.assert_panel_access(self.install())
        blocked = self.prefix / 'forwarding-blocked'
        failure = self.prefix / 'guard-deletion-fails'
        blocked6 = self.prefix / 'forwarding-blocked6'
        self.executable(self.prefix / 'usr/sbin/ip6tables', '''
case "$*" in
    *'-C FORWARD '*'-j DROP') test -f "$KEENPROXY_PREFIX/forwarding-blocked6" ;;
    *'-S FORWARD')
        echo '-P FORWARD ACCEPT'
        if [ -f "$KEENPROXY_PREFIX/forwarding-blocked6" ]; then
            echo '-A FORWARD -m comment --comment keenproxy-release-guard -j DROP'
        fi ;;
    *'-D FORWARD '*'-j DROP')
        [ "$(cat "$KEENPROXY_PREFIX/guard-deletion-fails" 2>/dev/null)" != 6 ] || exit 1
        rm -f "$KEENPROXY_PREFIX/forwarding-blocked6" ;;
    *) exit 2 ;;
esac''')
        self.executable(self.prefix / 'usr/sbin/iptables', '''
case "$*" in
    *'-C FORWARD '*'-j DROP') test -f "$KEENPROXY_PREFIX/forwarding-blocked" ;;
    *'-S FORWARD')
        echo '-P FORWARD ACCEPT'
        if [ -f "$KEENPROXY_PREFIX/forwarding-blocked" ]; then
            echo '-A FORWARD -m comment --comment keenproxy-release-guard -j DROP'
        fi ;;
    *'-D FORWARD '*'-j DROP')
        [ "$(cat "$KEENPROXY_PREFIX/guard-deletion-fails" 2>/dev/null)" != 4 ] || exit 1
        rm -f "$KEENPROXY_PREFIX/forwarding-blocked" ;;
    *'-I FORWARD '*'-j DROP')
        touch "$KEENPROXY_PREFIX/forwarding-blocked"
        printf 'reblocked IPv4\\n' >> "$KEENPROXY_PREFIX/actions" ;;
    *'-t nat -C PREROUTING -j KEENPROXY_DNS'|*'-t nat -C PREROUTING -j KEENPROXY_TCP')
        test -f "$KEENPROXY_PREFIX/running" ;;
    *'-t mangle -S') exit 0 ;;
    *) exit 2 ;;
esac''')
        config = 'schema_version: 1\n# operator configuration\n'
        self.config.write_text(config)
        token = self.config.with_name('token')
        token.write_text('private token\n')
        requests = self.requests.read_bytes()

        for family in ('4', '6'):
            blocked.touch()
            blocked6.touch()
            failure.write_text(family)
            actions = self.prefix / 'actions'
            before = len(actions.read_text())
            result = self.bootstrap('--uninstall')
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(f'could not release IPv{family} forwarding guard: rule is still present',
                          result.stderr)
            self.assertIn('forwarding guard remains active', result.stderr)
            self.assertNotIn('uninstalled', result.stdout)
            self.assertEqual(blocked.exists(), family == '4')
            self.assertEqual(blocked6.exists(), family == '6')
            if family == '6':
                rollback = actions.read_text()[before:].splitlines()
                self.assertLess(rollback.index('reblocked IPv4'),
                                rollback.index(f'{self.service} start'))
            self.assert_installed(first)
            self.assertTrue((self.prefix / 'enabled').exists())
            self.assertEqual(self.config.read_text(), config)
            self.assertEqual(token.read_text(), 'private token\n')

        failure.unlink()
        result = self.bootstrap('--uninstall')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('KeenProxy uninstalled.', result.stdout)
        for path in (blocked, blocked6, self.binary, self.service, self.release_record,
                     self.prefix / 'running', self.prefix / 'enabled'):
            self.assertFalse(path.exists(), path)
        self.assertEqual(self.config.read_text(), config)
        self.assertEqual(token.read_text(), 'private token\n')
        self.assertEqual(self.requests.read_bytes(), requests)
        self.assert_clean()

    def test_transactions_never_stage_native_payload_on_tmpfs(self):
        self.release('v1.2.3')
        self.command('mktemp', '''
case "$*" in
    *"$KEENPROXY_PREFIX/tmp/"*|*"$KEENPROXY_PREFIX/var/"*) exit 93 ;;
esac
exec /usr/bin/mktemp "$@"''')
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_clean()

    def test_expected_current_is_checked_before_download(self):
        self.release('v1.2.3')
        result = self.install('--version', 'v1.2.3', '--expect-current', 'v1.2.2')
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.requests.exists())


class NativeNFTTest(NativeFixture):
    def nft_release(self, tag):
        return self.release(tag, dry_run='''
case "$1" in
    -dry-run)
        printf '%s\\n' 'synthetic-password' '# nft -f -' \\
            'create table ip keenproxy { comment "keenproxy-managed-v1"; }' ;;
    -check-nft|-verify-nft)
        [ "$#" -eq 3 ] && [ "$2" = -config ] && [ -f "$3" ] || exit 99
        printf '%s\\n' "$1" >> "$KEENPROXY_PREFIX/actions"
        case "$1" in
            -check-nft)
                if [ -f "$KEENPROXY_PREFIX/reject-nft-preflight" ]; then
                    echo synthetic-password >&2
                    exit 1
                fi ;;
            -verify-nft)
                [ -f "$KEENPROXY_PREFIX/running" ] &&
                    [ ! -f "$KEENPROXY_PREFIX/reject-nft-readiness" ] ;;
        esac ;;
    *) exit 99 ;;
esac
''')

    def test_native_install_uses_preflight_and_live_verification_without_xtables(self):
        candidate = self.nft_release('v1.2.3')
        for name in ('iptables', 'iptables-restore', 'ip6tables'):
            (self.prefix / 'usr/sbin' / name).unlink()

        result = self.install('--no-pkg-install')

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_installed(candidate)
        self.assertEqual((self.prefix / 'actions').read_text().splitlines(), [
            '-check-nft', f'{self.service} start', '-verify-nft', f'{self.service} enable',
        ])
        self.assertNotIn('synthetic-password', result.stdout + result.stderr)

    def test_native_preflight_failure_leaves_previous_service_running(self):
        first = self.release('v1.2.3')
        self.assert_panel_access(self.install())
        actions = self.prefix / 'actions'
        before = actions.read_text()
        self.nft_release('v1.2.4')
        (self.prefix / 'reject-nft-preflight').touch()

        result = self.install('--version', 'v1.2.4')

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('candidate nftables preflight failed', result.stderr)
        self.assertNotIn('synthetic-password', result.stdout + result.stderr)
        self.assertEqual(actions.read_text(), before + '-check-nft\n')
        self.assert_installed(first)

    def test_failed_live_verification_rolls_back_to_previous_native_release(self):
        first = self.nft_release('v1.2.3')
        self.assert_panel_access(self.install())
        next_release = self.nft_release('v1.2.4')
        next_release.write_text(next_release.read_text().replace(
            '[ ! -f "$KEENPROXY_PREFIX/reject-nft-readiness" ]', 'false'))
        self.write_checksums(next_release.parent)
        self.command('sleep', 'exit 0')
        actions = self.prefix / 'actions'
        actions.write_text('')

        result = self.install('--version', 'v1.2.4')

        self.assertNotEqual(result.returncode, 0)
        self.assert_installed(first)
        observed = actions.read_text().splitlines()
        self.assertLess(observed.index('-check-nft'), observed.index(f'{self.service} stop'))
        self.assertIn('-verify-nft', observed[observed.index(f'{self.service} start') + 1:])
        self.assertEqual(observed[-2:], [f'{self.service} start', '-verify-nft'])

    def test_failed_previous_dry_run_does_not_prevent_service_rollback(self):
        first = self.release('v1.2.3', dry_run='''
if [ -f "$KEENPROXY_PREFIX/reject-previous-dry-run" ]; then
    echo synthetic-password
    exit 1
fi
''')
        self.assert_panel_access(self.install())
        (self.prefix / 'reject-previous-dry-run').touch()
        self.release('v1.2.4', start=False)
        self.executable(self.prefix / 'usr/sbin/iptables', '''
case "$*" in
    *'-D FORWARD'*) touch "$KEENPROXY_PREFIX/guard-released" ;;
esac
exit 0
''')

        result = self.install('--version', 'v1.2.4')

        self.assertNotEqual(result.returncode, 0)
        self.assert_installed(first)
        self.assertIn('firewall backend could not be verified', result.stderr)
        self.assertNotIn('synthetic-password', result.stdout + result.stderr)
        self.assertFalse((self.prefix / 'guard-released').exists())

    def install_nft_boundary(self):
        self.executable(self.prefix / 'usr/sbin/nft', '''
table="$KEENPROXY_PREFIX/nft-table"
case "$*" in
    'list tables')
        cat "$KEENPROXY_PREFIX/other-nft-tables"
        if [ -f "$table" ]; then printf '%s\\n' 'table ip keenproxy'; fi ;;
    '-a -t list table ip keenproxy')
        [ ! -f "$KEENPROXY_PREFIX/nft-unreadable" ] && cat "$table" ;;
    'delete table ip handle 17') rm "$table" ;;
    *) exit 99 ;;
esac
''')
        unrelated = self.prefix / 'other-nft-tables'
        unrelated.write_text('table inet fw4\ntable inet keenproxy\ntable ip unrelated\n')
        return self.prefix / 'nft-table', unrelated

    def test_uninstall_cleans_only_owned_nft_table_even_without_payload(self):
        table, unrelated = self.install_nft_boundary()
        listing = ('table ip keenproxy { # handle 17\n\n'
                   '\tflags dormant\n\tcomment "keenproxy-managed-v1"\n'
                   '\tchain prerouting { # handle 9\n\t}\n}\n')
        other_tables = unrelated.read_text()
        for managed in (True, False):
            with self.subTest(managed=managed):
                if managed:
                    self.nft_release('v1.2.3')
                    self.assert_panel_access(self.install())
                table.write_text(listing)

                result = self.install('--uninstall')

                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertFalse(table.exists())
                self.assertFalse(self.binary.exists())
                self.assertEqual(unrelated.read_text(), other_tables)

    def test_uninstall_does_not_take_ownership_from_late_comment(self):
        table, _ = self.install_nft_boundary()
        for body in ('\tchain prerouting { # handle 9\n'
                     '\t\tcomment "keenproxy-managed-v1"\n\t}\n',
                     '\tcomment "foreign-owned"\n'
                     '\tcomment "keenproxy-managed-v1"\n'):
            with self.subTest(body=body):
                listing = f'table ip keenproxy {{ # handle 17\n{body}}}\n'
                table.write_text(listing)

                result = self.install('--uninstall')

                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(table.read_text(), listing)

    def test_uninstall_fails_closed_when_ownership_cannot_be_read(self):
        table, _ = self.install_nft_boundary()
        for unreadable in (True, False):
            with self.subTest(unreadable=unreadable):
                table.write_text('table ip keenproxy { # handle -17\n'
                                 '\tcomment "keenproxy-managed-v1"\n}\n')
                flag = self.prefix / 'nft-unreadable'
                if unreadable:
                    flag.touch()
                else:
                    flag.unlink()

                result = self.install('--uninstall')

                self.assertNotEqual(result.returncode, 0)
                self.assertTrue(table.exists())

    def test_uninstall_without_executable_nft_leaves_previous_service_running(self):
        first = self.nft_release('v1.2.3')
        self.assert_panel_access(self.install())
        actions = self.prefix / 'actions'
        before = actions.read_bytes()
        nft = self.prefix / 'usr/sbin/nft'
        nft.unlink()
        for missing in (True, False):
            with self.subTest(missing=missing):
                if not missing:
                    nft.write_text('#!/bin/sh\nexit 0\n')

                result = self.install('--uninstall')

                self.assertNotEqual(result.returncode, 0)
                self.assertIn('restore /usr/sbin/nft', result.stderr)
                self.assertEqual(actions.read_bytes(), before)
                self.assert_installed(first)


class NativeSafetyTest(NativeFixture):
    def test_auto_detection_selects_native_but_keeps_managed_entware(self):
        self.release('v1.2.3')
        del self.env['KEENPROXY_PLATFORM']
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.binary.exists())
        self.executable(self.prefix / 'etc/init.d/rc.unslung', 'exit 0')
        self.executable(self.prefix / 'etc/init.d/S99keenproxy',
                        '# KeenProxy Entware service\nexit 1')
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.prefix / 'bin/keenproxy').exists())

    def test_action_and_installer_locks_leave_existing_release_intact(self):
        first = self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        self.release('v1.2.4')
        for relative in ('var/run/keenproxy/action.lock', 'var/lock/keenproxy-install.lock'):
            with self.subTest(lock=relative):
                lock = self.prefix / relative
                lock.mkdir(parents=True)
                try:
                    result = self.install('--version', 'v1.2.4')
                    self.assertNotEqual(result.returncode, 0)
                    self.assertTrue(lock.exists())
                    self.assertEqual(self.binary.read_bytes(), first.read_bytes())
                finally:
                    lock.rmdir()

    def test_native_candidate_validation_hides_credentials(self):
        self.release('v1.2.3', dry_run='echo private-credential >&2; exit 1')
        result = self.install()
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn('private-credential', result.stdout + result.stderr)
        self.assertFalse(self.binary.exists())
        self.assertFalse(self.config.exists())
        self.assert_clean()

    def test_symlink_binary_and_config_leave_target_untouched(self):
        self.release('v1.2.3')
        target = self.root / 'operator-file'
        target.write_text('operator content\n')
        for path in (self.binary, self.config):
            with self.subTest(path=path):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.symlink_to(target)
                try:
                    self.assertNotEqual(self.install().returncode, 0)
                    self.assertTrue(path.is_symlink())
                    self.assertEqual(target.read_text(), 'operator content\n')
                finally:
                    path.unlink()


class ArchitectureTest(NativeFixture):
    def test_all_native_and_entware_assets_full_and_lite(self):
        cases = [('x86_64', 'amd64', '7f454c460201'),
                 ('x86_64', '386', '7f454c460101'),
                 ('i686', '386', '7f454c460101'),
                 ('armv7l', 'armv5', '7f454c460101'),
                 ('aarch64', 'arm64', '7f454c460201'),
                 ('mipsel', 'mipsle', '7f454c460101'),
                 ('mips', 'mipsle', '7f454c460101'),
                 ('mips', 'mipsbe', '7f454c460102')]
        for platform in ('openwrt', 'entware'):
            self.env['KEENPROXY_PLATFORM'] = platform
            self.executable(self.prefix / 'etc/init.d/rc.unslung', 'exit 0')
            for index, (cpu, suffix, header) in enumerate(cases):
                for lite in (False, True):
                    with self.subTest(platform=platform, cpu=cpu, suffix=suffix, lite=lite):
                        tag = f'v2.{index}.{int(lite)}'
                        folder = self.mirror / tag
                        if not folder.exists():
                            self.release(tag, arch=suffix, lite=lite)
                        self.env.update(CPU=cpu, ELF_HEADER=header)
                        for relative in (
                                'bin/keenproxy', 'usr/bin/keenproxy',
                                'etc/init.d/S99keenproxy', 'etc/init.d/keenproxy',
                                'share/keenproxy/release', 'usr/share/keenproxy/release',
                                'share/keenproxy/raw-only', 'usr/share/keenproxy/raw-only',
                                'running'):
                            path = self.prefix / relative
                            if path.exists() or path.is_symlink():
                                path.unlink()
                        args = ['--version', tag] + (['--lite'] if lite else [])
                        result = self.install(*args)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        asset = f'keenproxy-{"lite-" if lite else ""}linux-{suffix}'
                        self.assertIn('/' + asset, self.requests.read_text())

    def test_unknown_cpu_and_386_without_sse2_fail_closed(self):
        for cpu, header, sse2 in [('riscv64', '7f454c460201', '1'),
                                  ('i686', '7f454c460101', '0'),
                                  ('x86_64', '7f454c460101', '0')]:
            with self.subTest(cpu=cpu):
                self.env.update(CPU=cpu, ELF_HEADER=header, SSE2=sse2)
                self.assertNotEqual(self.install().returncode, 0)
                self.assertFalse(self.binary.exists())


class ProcdControllerTest(NativeFixture):
    def setUp(self):
        super().setUp()
        self.env.pop('KEENPROXY_SERVICE_LOCK_TOKEN', None)
        self.state = self.prefix / 'var/run/keenproxy'
        self.lock = self.state / 'action.lock'
        self.executable(self.binary, '''
[ "$*" = -startup-state-protocol ] || exit 1
case "$FIXTURE_PROTOCOL" in
    legacy) echo 'flag provided but not defined: -startup-state-protocol' >&2; exit 2 ;;
    *) echo 1 ;;
esac
''')
        self.env['FIXTURE_PROTOCOL'] = 'current'
        self.command('sleep', 'exit 0')
        self.executable(self.prefix / 'usr/sbin/iptables',
                        '[ "$FIXTURE_RESIDUAL_JUMP" = yes ]')
        self.env['FIXTURE_RESIDUAL_JUMP'] = 'no'

    def stop_command(self, body='service_stopped'):
        return ['/bin/sh', '-c', 'action=stop\n. "$1"\n' + body,
                'fixture', str(ROOT / 'tools/keenproxy.openwrt')]

    def stop_action(self, **env):
        return subprocess.run(self.stop_command(), env=dict(self.env, **env),
                              text=True, capture_output=True, timeout=5)

    def test_controller_reclaims_an_interrupted_stop(self):
        body = 'printf "%s\\n" locked\nread -r proceed\nservice_stopped'
        self.state.mkdir(parents=True)
        startup = self.state / 'startup-state'
        startup.write_text('active 42\n')
        with subprocess.Popen(self.stop_command(body), env=self.env, text=True,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as proc:
            try:
                self.assertTrue(select.select([proc.stdout], [], [], 5)[0],
                                'controller did not reach the stop callback')
                self.assertEqual(proc.stdout.readline(), 'locked\n')
                blocked = self.stop_action()
                self.assertNotEqual(blocked.returncode, 0)
                self.assertIn('service action already in progress', blocked.stderr)
                self.assertTrue(startup.exists())
                with self.assertRaises(FileExistsError):
                    self.lock.mkdir()
            finally:
                proc.kill()
                proc.wait(timeout=5)

        self.assertTrue(self.lock.exists())
        stopped = self.stop_action()
        self.assertEqual(stopped.returncode, 0, stopped.stderr)
        self.assertFalse(startup.exists())
        self.assertFalse(os.path.lexists(self.lock))

    def test_controller_excludes_manual_stops_but_allows_installer_delegation(self):
        gate = self.state / '.keenproxy-action-v1'
        marker = gate / 'action.lock'
        marker.mkdir(parents=True)
        owner = marker / 'owner'
        owner.write_text('installer\nignored metadata\n')
        self.lock.symlink_to(marker.relative_to(self.state))
        fd = os.open(gate, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            blocked = self.stop_action()
            self.assertNotEqual(blocked.returncode, 0)
            self.assertIn('service action already in progress', blocked.stderr)
            delegated = self.stop_action(KEENPROXY_SERVICE_LOCK_TOKEN='installer')
            self.assertEqual(delegated.returncode, 0, delegated.stderr)
            self.assertEqual(owner.read_text(), 'installer\nignored metadata\n')
            self.assertTrue(self.lock.is_symlink())
        finally:
            os.close(fd)

        recovered = self.stop_action()
        self.assertEqual(recovered.returncode, 0, recovered.stderr)
        self.assertFalse(owner.exists())
        self.assertFalse(os.path.lexists(self.lock))

    def test_controller_preserves_unrecognized_markers(self):
        self.lock.mkdir(parents=True)
        owner = self.lock / 'owner'
        owner.write_text('legacy installer\n')
        result = self.stop_action()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(owner.read_text(), 'legacy installer\n')
        owner.unlink()
        self.lock.rmdir()

        foreign = '.keenproxy-action-v1/action.lock\n'
        self.lock.symlink_to(foreign)
        result = self.stop_action()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(os.readlink(self.lock), foreign)

    def test_controller_preserves_token_on_unrecognized_marker(self):
        target = './.keenproxy-action-v1/action.lock'
        marker = self.state / target
        marker.mkdir(parents=True)
        owner = marker / 'owner'
        owner.write_text('installer\n')
        self.lock.symlink_to(target)
        result = self.stop_action()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('service action already in progress', result.stderr)
        self.assertEqual(os.readlink(self.lock), target)
        self.assertEqual(owner.read_text(), 'installer\n')

    def test_controller_rejects_symlinked_lock_directories(self):
        foreign = self.root / 'foreign'
        foreign.mkdir()
        owner = foreign / 'owner'
        owner.write_text('leave intact\n')
        gate = self.state / '.keenproxy-action-v1'
        for directory in (gate, gate / 'action.lock'):
            with self.subTest(directory=directory.name):
                directory.parent.mkdir(parents=True, exist_ok=True)
                directory.symlink_to(foreign)
                result = self.stop_action()
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(owner.read_text(), 'leave intact\n')
                self.assertTrue(directory.is_symlink())
                directory.unlink()

    def test_controller_without_flock_uses_legacy_mkdir(self):
        path = self.root / 'no-flock'
        path.mkdir()
        for name in ('grep', 'mkdir', 'pidof', 'rm', 'rmdir'):
            (path / name).symlink_to(shutil.which(name, path=self.env['PATH']))
        result = subprocess.run(self.stop_command('''
test -d "$keenproxy_state/action.lock" &&
    test ! -L "$keenproxy_state/action.lock" && service_stopped
'''), env=dict(self.env, PATH=str(path)), text=True, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(os.path.lexists(self.lock))

    def test_controller_startup_failure_cleans_up_without_recursive_rc_common(self):
        controller = ROOT / 'tools/keenproxy.openwrt'
        self.assertTrue(controller.exists(), 'native procd release asset is required')
        self.command('sleep', 'exit 0')
        result = subprocess.run(
            ['sh', '-c', '''
action=start
. "$1"
procd_running() { return 1; }
procd_open_instance() { :; }
procd_set_param() { :; }
procd_close_instance() { :; }
procd_kill() { echo "killed $1"; }
start_service || exit 94
service_started
''', 'fixture', str(controller)],
            env=self.env, text=True, capture_output=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('startup failed', result.stderr)
        self.assertIn('killed keenproxy', result.stdout)
        self.assertFalse((self.prefix / 'var/run/keenproxy/action.lock').exists())

    def test_controller_only_accepts_pid_markers_or_the_legacy_firewall_check(self):
        controller = ROOT / 'tools/keenproxy.openwrt'
        marker = self.prefix / 'var/run/keenproxy/startup-state'
        for mode, pid, jump, legacy, ready in (
            ('management-only', 42, False, False, True),
            ('active', 42, False, False, True),
            ('active', 43, True, False, False),
            ('', 42, True, False, False),
            ('', 42, True, True, True),
        ):
            with self.subTest(mode=mode, marker_pid=pid, jump=jump, legacy=legacy):
                self.env['FIXTURE_RESIDUAL_JUMP'] = 'yes' if jump else 'no'
                self.env['FIXTURE_PROTOCOL'] = 'legacy' if legacy else 'current'
                result = subprocess.run(
                    ['sh', '-c', '''
action=start
. "$1"
started=no
procd_running() { [ "$*" = 'keenproxy instance1' ] && [ "$started" = yes ]; }
procd_kill() { echo "killed $1"; }
procd_open_instance() { [ "$1" = instance1 ] || exit 92; }
procd_close_instance() { :; }
procd_set_param() {
    if [ "$1" = env ]; then
        [ "$2" = "KEENPROXY_STARTUP_STATE_FILE=$keenproxy_startup_state" ] || exit 93
    fi
}
ubus() {
    [ "$*" = 'call service list {"name":"keenproxy"}' ] || return 1
    printf '%s\\n' '{"keenproxy":{"instances":{"instance1":{"running":true,"pid":42}}}}'
}
jsonfilter() {
    [ "$*" = '-e @.keenproxy.instances.instance1.pid' ] || return 1
    IFS= read -r input || return 1
    printf '%s\\n' 42
}
readlink() {
    case "$1" in /proc/42/exe|/proc/43/exe) printf '%s\\n' "$keenproxy_binary" ;; esac
}
printf '%s\\n' 'management-only 42' > "$keenproxy_startup_state"
start_service || exit 94
[ ! -e "$keenproxy_startup_state" ] || exit 95
if [ -n "$2" ]; then printf '%s %s\\n' "$2" "$3" > "$keenproxy_startup_state"; fi
started=yes
service_started || exit $?
start_service && service_started && service_stopped
''', 'fixture', str(controller), mode, str(pid)],
                    env=self.env, text=True, capture_output=True, timeout=5)
                if ready:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertNotIn('killed keenproxy', result.stdout)
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('startup failed', result.stderr)
                    self.assertIn('killed keenproxy', result.stdout)
                self.assertFalse(marker.exists())
                self.assertFalse(marker.with_name('action.lock').exists())


class NativeDependenciesTest(NativeFixture):
    firewall_tools = ('iptables', 'iptables-restore')
    load_redirect = 'touch "$KEENPROXY_PREFIX/redirect-ready"'
    restore_requiring_redirect = '''
[ "$*" = '--noflush --test' ] || exit 99
case "$(cat)" in
    '*nat'*'-j REDIRECT --to-ports '*)
        if [ ! -f "$KEENPROXY_PREFIX/redirect-ready" ]; then
            echo 'Warning: Extension REDIRECT revision 0 not supported, missing kernel module?' >&2
        fi ;;
esac
'''

    def remove_tools(self, *names):
        for name in names:
            (self.prefix / 'usr/sbin' / name).unlink()

    def install_tool(self, name, script='exit 0'):
        source = self.root / f'package-{name}'
        source.write_text('#!/bin/sh\n' + script + '\n')
        target = self.prefix / 'usr/sbin' / name
        return (f'cp {shlex.quote(str(source))} {shlex.quote(str(target))} && '
                f'chmod 755 {shlex.quote(str(target))}')

    def package_manager(self, kind, packages, location=None, *, fail_at=None, update_output=''):
        if location is None:
            location = 'bin/opkg' if kind == 'opkg' else 'usr/bin/apk'
        path = self.prefix / location
        path.parent.mkdir(parents=True, exist_ok=True)
        branches = ''.join(
            f'                {package})\n'
            f'                    {action}\n'
            f'                    touch "$KEENPROXY_PREFIX/installed-{package}" ;;\n'
            for package, action in packages.items())
        if kind == 'opkg':
            script = f'''test "$1" = --offline-root && test "$2" = "$KEENPROXY_PREFIX" &&
    test "$3" = --conf-file && test "$4" = "$KEENPROXY_PREFIX/etc/opkg.conf" || exit 99
shift 4
if [ "$1 $2" = "status keenproxy" ] || [ "$1 $2" = "status keenproxy-lite" ]; then
    if [ -f "$KEENPROXY_PREFIX/installed-$2" ]; then
        printf 'Package: %s\\nStatus: install user installed\\n' "$2"
    fi
    exit 0
fi
printf '%s|%s\\n' "$0" "$*" >> "$KEENPROXY_PREFIX/manager.log"
case "$1" in
    update) {update_output or ':'}; exit {int(fail_at == 'update')} ;;
    list-installed)
        test -f "$KEENPROXY_PREFIX/installed-$2" || exit 0
        printf '%s - 1.0\\n' "$2" ;;
    install)
        { 'exit 1' if fail_at == 'install' else ':' }
        shift
        for package do
            case "$package" in
{branches}                *) touch "$KEENPROXY_PREFIX/installed-$package" ;;
            esac
        done ;;
    *) exit 2 ;;
esac'''
        else:
            script = f'''test "$1" = --root && test "$2" = "$KEENPROXY_PREFIX" || exit 99
shift 2
if [ "$1 $2 $3" = "list --installed keenproxy" ] || [ "$1 $2 $3" = "list --installed keenproxy-lite" ]; then
    if [ -f "$KEENPROXY_PREFIX/installed-$3" ]; then
        printf '%s-1.0 aarch64_generic {{fixture}} [installed]\\n' "$3"
    fi
    exit 0
fi
printf '%s|%s\\n' "$0" "$*" >> "$KEENPROXY_PREFIX/manager.log"
case "$1" in
    update) exit {int(fail_at == 'update')} ;;
    list)
        [ "$2" = --installed ] && [ "$3" = --manifest ] || exit 99
        { 'exit 2' if fail_at == 'query' else ':' }
        test -f "$KEENPROXY_PREFIX/installed-$4" || exit 0
        printf '%s 1.0-r0\\n' "$4" ;;
    add)
        { 'exit 1' if fail_at == 'install' else ':' }
        shift
        for package do
            case "$package" in
{branches}                *) touch "$KEENPROXY_PREFIX/installed-$package" ;;
            esac
        done ;;
    *) exit 2 ;;
esac'''
        self.executable(path, script)
        return path

    def manager_transactions(self):
        log = self.prefix / 'manager.log'
        self.assertTrue(log.exists(), 'the package manager was not invoked')
        return [line.split('|', 1) for line in log.read_text().splitlines()]

    def assert_package_transaction(self, kind, manager, packages):
        calls = self.manager_transactions()
        self.assertEqual({program for program, _ in calls}, {str(manager)})
        arguments = [arguments for _, arguments in calls]
        self.assertEqual(arguments.count('update'), 1, arguments)
        update = arguments.index('update')
        for package in packages:
            check = (f'list-installed {package}' if kind == 'opkg'
                     else f'list --installed --manifest {package}')
            self.assertIn(check, arguments)
            self.assertLess(arguments.index(check), update)
        install = arguments[update + 1]
        command = 'install' if kind == 'opkg' else 'add'
        self.assertEqual(install.split()[0], command, arguments)
        requested = install.split()[1:]
        self.assertCountEqual(requested, packages)

    def assert_missing_firewall_tools_installed(self, kind, location=None):
        self.remove_tools(*self.firewall_tools)
        action = ' && '.join((self.install_tool('iptables'),
                              self.install_tool('iptables-restore',
                                                self.restore_requiring_redirect)))
        manager = self.package_manager(kind, {
            'iptables-nft': action, 'kmod-nft-nat': ':',
            'kmod-ipt-nat-extra': self.load_redirect,
        }, location)
        binary = self.release('v1.2.3')

        result = self.install()

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_installed(binary)
        self.assertTrue((self.prefix / 'redirect-ready').exists())
        self.assert_package_transaction(
            kind, manager, ['iptables-nft', 'kmod-nft-nat', 'kmod-ipt-nat-extra'])

    def test_opkg_installs_missing_native_firewall_tools(self):
        self.assert_missing_firewall_tools_installed('opkg')

    def test_apk_installs_missing_native_firewall_tools(self):
        self.assert_missing_firewall_tools_installed('apk')

    def test_apk_at_sbin_installs_missing_native_firewall_tools(self):
        self.assert_missing_firewall_tools_installed('apk', 'sbin/apk')

    def test_provisions_flock_on_native_update(self):
        self.release('v1.2.3')
        self.assert_panel_access(self.install())
        candidate = self.release('v1.2.4')
        manager = self.package_manager('apk', {'flock': 'ln -s "$FIXTURE_FLOCK" "$PACKAGED_FLOCK"'})
        result = self.install_without_system_flock(
            '--version', 'v1.2.4', '--expect-current', 'v1.2.3', '--expect-variant', 'full',
            packaged='usr/bin/flock')
        self.assert_panel_access(result)
        self.assert_installed(candidate, current='v1.2.4', previous='v1.2.3')
        self.assert_package_transaction('apk', manager, ['flock'])

    def test_package_managers_are_not_invoked_when_firewall_tools_work(self):
        for kind in ('opkg', 'apk'):
            path = self.prefix / ('bin/opkg' if kind == 'opkg' else 'usr/bin/apk')
            path.parent.mkdir(parents=True, exist_ok=True)
            self.executable(path, '''
case "$*" in *keenproxy*) exit 0 ;; esac
printf '%s|%s\\n' "$0" "$*" >> "$KEENPROXY_PREFIX/manager.log"
exit 1''')
        binary = self.release('v1.2.3')

        result = self.install()

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_installed(binary)
        self.assertFalse((self.prefix / 'manager.log').exists())

    def test_failed_package_transaction_leaves_running_release_untouched(self):
        first = self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        actions = (self.prefix / 'actions').read_bytes()
        self.remove_tools(*self.firewall_tools)
        first_record = self.release_record.read_bytes()
        self.release('v1.2.4')

        for kind, install in (('opkg', 'install'), ('apk', 'add')):
            for stage in ('update', 'install'):
                with self.subTest(manager=kind, stage=stage):
                    manager = self.package_manager(kind, {}, fail_at=stage)
                    log = self.prefix / 'manager.log'
                    log.unlink(missing_ok=True)
                    try:
                        result = self.install('--version', 'v1.2.4', '--expect-current', 'v1.2.3')
                    finally:
                        manager.unlink()

                    self.assertNotEqual(result.returncode, 0)
                    message = ('could not refresh OpenWrt' if stage == 'update'
                               else 'could not install OpenWrt packages')
                    self.assertIn(message, result.stderr)
                    self.assertEqual((self.prefix / 'actions').read_bytes(), actions)
                    self.assertEqual(self.release_record.read_bytes(), first_record)
                    self.assertTrue((self.prefix / 'enabled').exists())
                    self.assert_installed(first)
                    arguments = [args for _, args in self.manager_transactions()]
                    self.assertIn('update', arguments)
                    transactions = [args for args in arguments if args.startswith(install + ' ')]
                    if stage == 'update':
                        self.assertEqual(transactions, [])
                    else:
                        self.assertEqual(len(transactions), 1)
                        self.assertIn('iptables-nft', transactions[0].split())

    def assert_opkg_rejects_bad_signature(self, marker, stream):
        first = self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        actions = (self.prefix / 'actions').read_bytes()
        self.remove_tools(*self.firewall_tools)
        action = ' && '.join(self.install_tool(name) for name in self.firewall_tools)
        self.release('v1.2.4')
        self.package_manager('opkg', {'iptables-nft': action},
                             update_output=f'echo {shlex.quote(marker)} >&{stream}')

        result = self.install('--version', 'v1.2.4')

        self.assertNotEqual(result.returncode, 0)
        self.assertIn(marker, result.stdout + result.stderr)
        self.assertIn('could not refresh OpenWrt opkg package indexes', result.stderr)
        self.assertEqual(self.manager_transactions()[-1][1], 'update')
        self.assertFalse((self.prefix / 'installed-iptables-nft').exists())
        self.assertEqual((self.prefix / 'actions').read_bytes(), actions)
        self.assert_installed(first)

    def test_opkg_zero_exit_with_failed_signature_stops_before_install(self):
        self.assert_opkg_rejects_bad_signature('Signature check failed.', '1')

    def test_opkg_zero_exit_with_wrong_signature_file_stops_before_install(self):
        self.assert_opkg_rejects_bad_signature('Remove wrong Signature file.', '2')

    def test_native_opkg_requires_signature_checking_only_when_installing(self):
        first = self.release('v1.2.3')
        (self.prefix / 'etc/opkg.conf').write_text('# option check_signature\n')
        manager = self.package_manager('opkg', {})
        self.assert_panel_access(self.install())
        actions = (self.prefix / 'actions').read_bytes()
        self.release('v1.2.4')
        self.remove_tools(*self.firewall_tools)
        log = self.prefix / 'manager.log'
        self.assertFalse(log.exists())

        result = self.install('--version', 'v1.2.4')

        self.assertNotEqual(result.returncode, 0)
        calls = self.manager_transactions()
        self.assertTrue(all(path == str(manager) and args.startswith('list-installed ')
                            for path, args in calls), calls)
        self.assertIn('opkg signature checking must be enabled', result.stderr)
        self.assertEqual((self.prefix / 'actions').read_bytes(), actions)
        self.assert_installed(first)

    def test_apk_database_failure_is_not_treated_as_missing_packages(self):
        first = self.release('v1.2.3')
        self.assert_panel_access(self.install())
        actions = (self.prefix / 'actions').read_bytes()
        self.release('v1.2.4')
        self.remove_tools(*self.firewall_tools)
        self.package_manager('apk', {}, fail_at='query')

        result = self.install('--version', 'v1.2.4')

        self.assertNotEqual(result.returncode, 0)
        calls = [args for _, args in self.manager_transactions()]
        self.assertEqual(calls, ['list --installed --manifest iptables-nft'])
        self.assertIn('could not query OpenWrt apk packages', result.stderr)
        self.assertEqual((self.prefix / 'actions').read_bytes(), actions)
        self.assert_installed(first)

    def test_registered_package_with_missing_tool_fails_before_service_actions(self):
        first = self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        actions = (self.prefix / 'actions').read_bytes()
        self.remove_tools('iptables-restore')
        self.executable(self.prefix / 'usr/sbin/iptables', '''
        case "$1" in --version) echo 'iptables v1.8.9 (nf_tables)' ;; esac
''')
        (self.prefix / 'installed-iptables-nft').touch()
        (self.prefix / 'installed-kmod-ipt-nat-extra').touch()
        (self.prefix / 'etc/opkg.conf').write_text('# option check_signature\n')
        self.package_manager('opkg', {})
        self.release('v1.2.4')

        result = self.install('--version', 'v1.2.4')

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('iptables tools are missing', result.stderr)
        self.assertEqual((self.prefix / 'actions').read_bytes(), actions)
        self.assertEqual([args for _, args in self.manager_transactions()],
                         ['list-installed iptables-nft', 'list-installed kmod-ipt-nat-extra'])
        self.assert_installed(first)

    def test_nft_backend_without_restore_installs_the_tool_package(self):
        self.executable(self.prefix / 'usr/sbin/iptables', '''
case "$*" in
    *'--version') echo 'iptables v1.8.9 (nf_tables)' ;;
    *) exit 0 ;;
esac''')
        self.remove_tools('iptables-restore')
        (self.prefix / 'installed-kmod-ipt-nat-extra').touch()
        manager = self.package_manager(
            'apk', {'iptables-nft': self.install_tool('iptables-restore')})
        binary = self.release('v1.2.3')

        result = self.install()

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_installed(binary)
        self.assert_package_transaction('apk', manager, ['iptables-nft'])

    def test_legacy_backend_without_restore_fails_before_service_mutation(self):
        first = self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        actions = (self.prefix / 'actions').read_bytes()
        self.remove_tools('iptables-restore')
        self.executable(self.prefix / 'bin/opkg', '''
case "$*" in *keenproxy*) exit 0 ;; esac
printf '%s|%s\\n' "$0" "$*" >> "$KEENPROXY_PREFIX/manager.log"
exit 0''')
        self.release('v1.2.4')

        result = self.install('--version', 'v1.2.4')

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('repair that backend manually', result.stderr)
        self.assertFalse((self.prefix / 'manager.log').exists())
        self.assertEqual((self.prefix / 'actions').read_bytes(), actions)
        self.assertEqual(self.binary.read_bytes(), first.read_bytes())
        self.assertTrue((self.prefix / 'running').exists())
        self.assert_clean()

    def test_legacy_backend_without_iptables_does_not_install_nft(self):
        self.remove_tools('iptables')
        self.executable(self.prefix / 'usr/sbin/iptables-restore', '''
echo 'iptables-restore v1.8.9 (legacy)'
''')
        self.package_manager('opkg', {})
        self.release('v1.2.3')

        result = self.install()

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('repair that backend manually', result.stderr)
        self.assertFalse((self.prefix / 'manager.log').exists())
        self.assertFalse((self.prefix / 'actions').exists())
        self.assert_clean()

    def test_new_udp_plan_fails_before_stopping_running_release(self):
        first = self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        actions = (self.prefix / 'actions').read_bytes()
        self.require_tproxy_package()
        self.release('v1.2.4', dry_run='''
echo '# jumps'
if grep -q 'concurrent Apply' "$3"; then
    echo 'iptables -t mangle -I PREROUTING 1 -j KEENPROXY_UDP'
else
    printf '\\n# concurrent Apply\\n' >> "$3"
fi
''')

        result = self.install('--version', 'v1.2.4')

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('OpenWrt TPROXY tools unavailable', result.stderr)
        self.assertFalse((self.prefix / 'manager.log').exists())
        self.assertEqual((self.prefix / 'actions').read_bytes(), actions)
        self.assert_installed(first)

    def test_dnat_preflight_keeps_running_release_and_retries_only_lock_contention(self):
        first = self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        actions = (self.prefix / 'actions').read_bytes()
        candidate = self.release('v1.2.4', dry_run='''
printf '%s\\n' 'synthetic-password' '# iptables-restore --noflush' '*filter' \\
    ':KEENPROXY_DNS_GUARD - [0:0]' \\
    '-A KEENPROXY_DNS_GUARD -p udp --dport 853 -m conntrack --ctdir ORIGINAL --ctorigdstport 53 --ctstate DNAT -j RETURN' \\
    COMMIT '# jumps'
''')
        probe = self.prefix / 'restore-probe'
        self.executable(self.prefix / 'usr/sbin/iptables-restore', '''
[ "$*" = '--noflush --test' ] || exit 99
rules=$(cat)
case "$rules" in '*nat'*) exit 0 ;; esac
printf '%s\\n' "$rules" > "$KEENPROXY_PREFIX/restore-probe"
exit 1
''')

        result = self.install('--version', 'v1.2.4')

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('candidate firewall preflight failed', result.stderr)
        self.assertIn('--ctstate DNAT', probe.read_text())
        self.assertNotIn('synthetic-password', probe.read_text())
        self.assertEqual((self.prefix / 'actions').read_bytes(), actions)
        self.assert_installed(first)

        self.command('sleep', 'exit 0')
        self.executable(self.prefix / 'usr/sbin/iptables-restore', '''
[ "$*" = '--noflush --test' ] || exit 99
read -r first
[ "$first" != '*nat' ] || exit 0
if [ ! -f "$KEENPROXY_PREFIX/lock-seen" ]; then
    touch "$KEENPROXY_PREFIX/lock-seen"
    printf '%s\\n' 'Another app is currently holding the xtables lock.' >&2
    exit 1
fi
[ "$first" = '*filter' ]
''')
        result = self.install('--version', 'v1.2.4')

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_installed(candidate, current='v1.2.4', previous='v1.2.3')

    def planned_tproxy_release(self, tag='v1.2.3'):
        return self.release(tag, dry_run='''
echo '# jumps'
echo 'iptables -t mangle -I PREROUTING 1 -j KEENPROXY_UDP'
''')

    def require_tproxy_package(self):
        self.executable(self.prefix / 'usr/sbin/iptables', '''
case "$*" in
    *'-t mangle -S')
        [ -f "$KEENPROXY_PREFIX/tproxy-ready" ] || exit 0
        echo '-A PREROUTING -j KEENPROXY_UDP' ;;
    *'-t mangle -j TPROXY -h')
        [ -f "$KEENPROXY_PREFIX/tproxy-ready" ] || exit 1
        echo 'TPROXY target options: --on-port PORT' ;;
    *) exit 0 ;;
esac''')
        return self.package_manager(
            'opkg', {'iptables-mod-tproxy':
                     'touch "$KEENPROXY_PREFIX/tproxy-ready"'})

    def test_planned_udp_installs_missing_tproxy_support_once(self):
        manager = self.require_tproxy_package()
        binary = self.planned_tproxy_release()

        result = self.install()

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_installed(binary)
        self.assert_package_transaction('opkg', manager, ['iptables-mod-tproxy'])

    def test_tproxy_package_not_requested_without_planned_udp(self):
        self.require_tproxy_package()
        binary = self.release('v1.2.3')

        result = self.install()

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_installed(binary)
        self.assertFalse((self.prefix / 'manager.log').exists())

    def modular_nftables(self):
        self.command('uname', '''
case "$1" in -r) echo 6.6.119 ;; *) echo "$CPU" ;; esac
''')
        modules = self.prefix / 'lib/modules/6.6.119'
        modules.mkdir(parents=True)
        (modules / 'nf_tables.ko').touch()
        return modules

    def test_missing_nat_with_nft_tools_requests_only_the_kernel_module(self):
        iptables = self.prefix / 'usr/sbin/iptables'
        self.executable(iptables, '''
case "$*" in
    *'-t nat -S') exit 0 ;;
    *'--version'|*'-V') echo 'iptables v1.8.9 (nf_tables)' ;;
    *) exit 0 ;;
esac''')
        modules = self.modular_nftables()
        original = iptables.read_bytes()
        manager = self.package_manager(
            'opkg', {'kmod-nft-nat': 'touch "$KEENPROXY_PREFIX/lib/modules/6.6.119/nft_chain_nat.ko"'})
        binary = self.release('v1.2.3')

        result = self.install()

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_installed(binary)
        self.assert_package_transaction('opkg', manager, ['kmod-nft-nat'])
        self.assertTrue((modules / 'nft_chain_nat.ko').exists())
        self.assertEqual(iptables.read_bytes(), original)

    def test_firewall_probe_errors_do_not_start_package_transactions(self):
        first = self.release('v1.2.3')
        self.assert_panel_access(self.install())
        actions = (self.prefix / 'actions').read_bytes()
        self.package_manager('opkg', {})
        self.release('v1.2.4')
        self.command('sleep', 'exit 0')
        self.modular_nftables()
        log = self.prefix / 'manager.log'

        for tool, args, error in (
                ('iptables', '-t nat -S', 'Could not fetch rule set generation id: Permission denied'),
                ('iptables', '-t nat -S', 'Another app is currently holding the xtables lock.'),
                ('iptables-restore', '--noflush --test', 'Unknown restore error'),
                ('iptables-restore', '--noflush --test', 'Permission denied')):
            with self.subTest(tool=tool, error=error):
                log.unlink(missing_ok=True)
                path = self.prefix / 'usr/sbin' / tool
                original = path.read_bytes()
                self.executable(path, f'''
case "$*" in
    '--version') echo 'iptables v1.8.10 (nf_tables)' ;;
    {shlex.quote(args)}) echo {shlex.quote(error)} >&2; exit 1 ;;
esac''')
                try:
                    result = self.install('--version', 'v1.2.4')
                finally:
                    path.write_bytes(original)

                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(log.exists(), log.read_text() if log.exists() else '')
                message = 'xtables lock remained busy' if 'xtables lock' in error else error
                self.assertIn(message, result.stderr)
                self.assertEqual((self.prefix / 'actions').read_bytes(), actions)
                self.assert_installed(first)

    def test_redirect_is_provisioned_even_when_nat_listing_succeeds(self):
        iptables = self.prefix / 'usr/sbin/iptables'
        restore = self.prefix / 'usr/sbin/iptables-restore'
        self.executable(iptables, '''
case "$*" in
    '-t nat -S') exit 0 ;;
    '-w -t nat -C PREROUTING -j KEENPROXY_DNS'|'-w -t nat -C PREROUTING -j KEENPROXY_TCP') exit 0 ;;
    '-w -t mangle -S') exit 0 ;;
    '--version') echo 'iptables v1.8.10 (nf_tables)' ;;
    *) exit 99 ;;
esac''')
        self.executable(restore, self.restore_requiring_redirect)
        original_tools = [tool.read_bytes() for tool in (iptables, restore)]
        manager = self.package_manager('opkg', {'kmod-ipt-nat-extra': self.load_redirect})
        binary = self.release('v1.2.3')

        result = self.install('--no-pkg-install')

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('option check_signature', result.stderr)
        self.assertIn('Signature check failed', result.stderr)
        self.assertIn('Remove wrong Signature file', result.stderr)
        self.assertIn('opkg install kmod-ipt-nat-extra', result.stderr)
        self.assertNotIn('opkg update &&', result.stderr)
        log = self.prefix / 'manager.log'
        self.assertFalse(log.exists())
        self.assertFalse(self.binary.exists())

        self.assert_panel_access(self.install())
        self.assert_installed(binary)
        self.assertTrue((self.prefix / 'redirect-ready').exists())
        self.assert_package_transaction('opkg', manager, ['kmod-ipt-nat-extra'])
        self.assertEqual([tool.read_bytes() for tool in (iptables, restore)], original_tools)

        log.unlink()
        self.assert_panel_access(self.install())
        self.assertFalse(log.exists())

    def test_refreshed_iptables_plan_checks_redirect_without_provisioning(self):
        first = self.release('v1.2.3')
        self.assert_panel_access(self.install())
        actions = (self.prefix / 'actions').read_bytes()
        original_config = self.config.read_bytes()
        self.executable(self.prefix / 'usr/sbin/iptables-restore', self.restore_requiring_redirect)
        self.package_manager('opkg', {'kmod-ipt-nat-extra': self.load_redirect})
        candidate = self.release('v1.2.4', dry_run='''
if grep -q 'concurrent Apply' "$3"; then
    echo '# jumps'
else
    echo '# nft -f -'
    printf '\\n# concurrent Apply\\n' >> "$3"
fi
''')

        result = self.install('--version', 'v1.2.4')

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('IPv4 REDIRECT unavailable', result.stderr)
        self.assertFalse((self.prefix / 'manager.log').exists())
        self.assertEqual((self.prefix / 'actions').read_bytes(), actions)
        self.assert_installed(first)

        self.config.write_bytes(original_config)
        (self.prefix / 'redirect-ready').touch()
        self.assert_panel_access(self.install('--version', 'v1.2.4'))
        self.assertFalse((self.prefix / 'manager.log').exists())
        self.assert_installed(candidate, current='v1.2.4', previous='v1.2.3')

    def test_redirect_must_work_even_if_package_install_succeeds_or_is_registered(self):
        first = self.release('v1.2.3')
        self.assert_panel_access(self.install())
        actions = (self.prefix / 'actions').read_bytes()
        self.executable(self.prefix / 'usr/sbin/iptables-restore', self.restore_requiring_redirect)
        manager = self.package_manager('opkg', {'kmod-ipt-nat-extra': ':'})
        self.release('v1.2.4')
        log = self.prefix / 'manager.log'

        for registered in (False, True):
            with self.subTest(registered=registered):
                log.unlink(missing_ok=True)
                if registered:
                    (self.prefix / 'installed-kmod-ipt-nat-extra').touch()

                result = self.install('--version', 'v1.2.4')

                self.assertNotEqual(result.returncode, 0)
                self.assertIn('IPv4 REDIRECT unavailable', result.stderr)
                self.assertEqual((self.prefix / 'actions').read_bytes(), actions)
                self.assert_installed(first)
                if registered:
                    self.assertEqual(self.manager_transactions(),
                                     [[str(manager), 'list-installed kmod-ipt-nat-extra']])
                else:
                    self.assert_package_transaction('opkg', manager, ['kmod-ipt-nat-extra'])
                    self.assertTrue((self.prefix / 'installed-kmod-ipt-nat-extra').exists())

    def test_managed_update_refuses_to_install_missing_flock(self):
        first = self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        actions = (self.prefix / 'actions').read_bytes()
        first_record = self.release_record.read_bytes()
        self.release('v1.2.4')

        for kind, expected_cmd in (('opkg', 'opkg install flock'), ('apk', 'apk add flock')):
            with self.subTest(manager=kind):
                manager = self.package_manager(kind, {})
                log = self.prefix / 'manager.log'
                log.unlink(missing_ok=True)
                try:
                    result = self.install_without_system_flock(
                        '--version', 'v1.2.4', '--expect-current', 'v1.2.3',
                        '--expect-variant', 'full', '--no-pkg-install',
                        packaged='usr/bin/flock')
                finally:
                    manager.unlink()

                self.assertNotEqual(result.returncode, 0)
                self.assertIn('flock', result.stderr)
                self.assertIn(expected_cmd, result.stderr)
                self.assertFalse(log.exists())
                self.assertEqual((self.prefix / 'actions').read_bytes(), actions)
                self.assertEqual(self.release_record.read_bytes(), first_record)
                self.assert_installed(first)

    def test_managed_update_refuses_to_install_missing_firewall_tools(self):
        first = self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        actions = (self.prefix / 'actions').read_bytes()
        first_record = self.release_record.read_bytes()
        self.remove_tools(*self.firewall_tools)
        self.release('v1.2.4')

        for kind, expected_cmd in (('opkg', 'opkg install iptables-nft'),
                                   ('apk', 'apk add iptables-nft')):
            with self.subTest(manager=kind):
                manager = self.package_manager(kind, {})
                log = self.prefix / 'manager.log'
                log.unlink(missing_ok=True)
                try:
                    result = self.install(
                        '--version', 'v1.2.4', '--expect-current', 'v1.2.3',
                        '--expect-variant', 'full', '--no-pkg-install')
                finally:
                    manager.unlink()

                self.assertNotEqual(result.returncode, 0)
                self.assertIn('iptables-nft', result.stderr)
                self.assertIn(expected_cmd, result.stderr)
                self.assertFalse(log.exists())
                self.assertEqual((self.prefix / 'actions').read_bytes(), actions)
                self.assertEqual(self.release_record.read_bytes(), first_record)
                self.assert_installed(first)

    def test_managed_update_succeeds_with_no_pkg_install_when_prerequisites_present(self):
        self.release('v1.2.3')
        self.assert_panel_access(self.install())
        candidate = self.release('v1.2.4')
        for kind in ('opkg', 'apk'):
            self.package_manager(kind, {}, fail_at='update')
        result = self.install(
            '--version', 'v1.2.4', '--expect-current', 'v1.2.3',
            '--expect-variant', 'full', '--no-pkg-install')
        self.assert_panel_access(result)
        self.assert_installed(candidate, current='v1.2.4', previous='v1.2.3')
        self.assertFalse((self.prefix / 'manager.log').exists())

    def test_managed_update_fallback_refuses_missing_firewall_tools(self):
        first = self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        actions = (self.prefix / 'actions').read_bytes()
        first_record = self.release_record.read_bytes()
        self.remove_tools(*self.firewall_tools)
        self.package_manager('apk', {})
        folder = self.release('v1.2.4', dry_run='''
if [ -f "$KEENPROXY_PREFIX/preflight-attempted" ]; then
    exit 0
fi
touch "$KEENPROXY_PREFIX/preflight-attempted"
exit 1
''').parent
        (folder / 'bootstrap.sh').write_bytes(self.bootstrap_script.read_bytes())
        self.write_checksums(folder)

        result = self.install(
            '--version', 'v1.2.4', '--expect-current', 'v1.2.3',
            '--expect-variant', 'full', '--no-pkg-install')

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('retrying with the bootstrap from release v1.2.4', result.stderr)
        self.assertIn('apk add iptables-nft', result.stderr)
        self.assertFalse((self.prefix / 'manager.log').exists())
        self.assertEqual((self.prefix / 'actions').read_bytes(), actions)
        self.assertEqual(self.release_record.read_bytes(), first_record)
        self.assert_installed(first)


class NoStatUpdaterLockTest(NativeFixture):
    def hide_stat(self):
        self.command('stat', 'exit 127')

    def test_explicit_raw_full_and_lite_succeeds_without_stat(self):
        for lite in (False, True):
            with self.subTest(lite=lite):
                self.setUp()
                self.hide_stat()
                self.executable(self.prefix / 'bin/opkg', '''
printf '%s\\n' "$*" >> "$KEENPROXY_PREFIX/opkg-calls"
case "$*" in
    *' status keenproxy'|*' status keenproxy-lite') exit 0 ;;
    *) exit 77 ;;
esac''')
                candidate = self.release('v1.2.3', lite=lite)
                args = ['--version', 'v1.2.3'] + (['--lite'] if lite else [])
                result = self.install(*args)
                self.assert_panel_access(result)
                variant = 'lite' if lite else 'full'
                self.assertEqual(self.binary.read_bytes(), candidate.read_bytes())
                self.assertEqual(self.release_record.read_text(),
                                 f'current v1.2.3\nprevious \nvariant {variant}\n')
                share = self.prefix / 'usr/share/keenproxy'
                self.assertEqual((share / 'raw-only').read_bytes(), b'1\n')
                lock = share / 'updates/job.lock'
                self.assertTrue(lock.is_file() and not lock.is_symlink())
                self.assertEqual(lock.stat().st_mode & 0o777, 0o600)
                self.assertEqual(lock.parent.stat().st_mode & 0o777, 0o700)
                self.assertTrue((self.prefix / 'running').exists())
                calls = (self.prefix / 'opkg-calls').read_text().splitlines()
                self.assertTrue(calls)
                self.assertTrue(all(' status keenproxy' in call for call in calls), calls)

    def test_implicit_migration_full_and_lite_succeeds_without_stat(self):
        for lite in (False, True):
            with self.subTest(lite=lite):
                self.setUp()
                self.hide_stat()
                variant = 'lite' if lite else 'full'
                (self.prefix / 'etc/openwrt_release').write_text(
                    "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='24.10.5'\n")
                self.executable(self.prefix / 'bin/opkg', 'exit 0')
                self.release('v1.2.3', lite=lite)
                self.executable(self.binary, 'echo old-openwrt')
                self.executable(self.service,
                                '# KeenProxy OpenWrt service\nexit 0')
                self.release_record.write_text(
                    f'current v1.2.3\nprevious \nvariant {variant}\n')
                self.release_record.chmod(0o600)
                self.release('v1.2.4', lite=lite)
                self.add_package_assets('v1.2.4')
                installer_sha = self.package_installer()
                self.bootstrap_script = self.private_bootstrap(1, installer_sha)
                result = self.bootstrap('--version', 'v1.2.4')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual((self.prefix / 'installer-calls').read_text().splitlines(), [
                    f'fixture-installer --migrate --version v1.2.4 '
                    f'--expect-current v1.2.3 --expect-variant {variant}'
                ])
                self.assertEqual(self.release_record.read_text(),
                                 f'current v1.2.3\nprevious \nvariant {variant}\n')
                self.assertFalse((self.prefix / 'usr/share/keenproxy/raw-only').exists())

    def test_fail_closed_lock_metadata_without_stat(self):
        wrong_uid = 1 if os.geteuid() != 1 else 2
        for name in ('group-writable directory', 'other-writable directory',
                     'group-writable lock', 'other-writable lock',
                     'lock directory', 'lock symlink', 'wrong owner', 'malformed mode'):
            with self.subTest(name=name):
                self.setUp()
                self.hide_stat()
                self.release('v1.2.3')
                share = self.prefix / 'usr/share/keenproxy'
                updates = share / 'updates'
                lock = updates / 'job.lock'
                if name == 'group-writable directory':
                    updates.mkdir(mode=0o775)
                    updates.chmod(0o775)
                    lock.write_text('')
                    lock.chmod(0o600)
                elif name == 'other-writable directory':
                    updates.mkdir(mode=0o757)
                    updates.chmod(0o757)
                    lock.write_text('')
                    lock.chmod(0o600)
                elif name == 'group-writable lock':
                    updates.mkdir(mode=0o700)
                    lock.write_text('')
                    lock.chmod(0o660)
                elif name == 'other-writable lock':
                    updates.mkdir(mode=0o700)
                    lock.write_text('')
                    lock.chmod(0o602)
                elif name == 'lock directory':
                    updates.mkdir(mode=0o700)
                    lock.mkdir(mode=0o700)
                elif name == 'lock symlink':
                    updates.mkdir(mode=0o700)
                    external = self.root / 'external-lock'
                    external.write_text('external\n')
                    lock.symlink_to(external)
                else:
                    updates.mkdir(mode=0o700)
                    lock.write_text('')
                    lock.chmod(0o600)
                    if name == 'wrong owner' and os.geteuid() == 0:
                        os.chown(lock, wrong_uid, 0)
                    else:
                        uid, permissions = ((wrong_uid, '-rw-------') if name == 'wrong owner'
                                            else (os.geteuid(), '-wr-------'))
                        self.command('ls', f'''
last=
for arg in "$@"; do last=$arg; done
case "$last" in
    */updates/job.lock) printf '%s\\n' "{permissions} 1 {uid} 0 0 Jan 1 00:00 $last" ;;
    *) exec {shlex.quote(shutil.which('ls'))} "$@" ;;
esac
''')
                result = self.install('--version', 'v1.2.3')
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('unsafe updater job lock', result.stderr)
                self.assertFalse(self.binary.exists())
                self.assertFalse(self.config.exists())
                self.assertFalse(self.service.exists())
                self.assertFalse(self.release_record.exists())
                self.assertFalse((share / 'raw-only').exists())
                self.assertFalse((self.prefix / 'running').exists())
                self.assertFalse((self.prefix / 'installer-calls').exists())

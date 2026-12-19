"""Exercise release installation without network or a live router."""
from contextlib import contextmanager
import fcntl
import hashlib
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
ACCESS_URL = 'http://192.0.2.10:8086'
ACTION_GATE = '.keenproxy-action-v1'

class BootstrapFixture(unittest.TestCase):
    prefix_name = 'opt'
    bootstrap_script = ROOT / 'tools/bootstrap.sh'

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.prefix = self.root / self.prefix_name
        self.commands = self.root / 'commands'
        self.commands.mkdir()
        self.mirror = self.root / 'mirror'
        self.mirror.mkdir()
        self.requests = self.root / 'requests'
        self.env = dict(os.environ, PATH=f'{self.commands}:{os.environ["PATH"]}',
                        KEENPROXY_PREFIX=str(self.prefix), FIXTURES=str(self.mirror),
                        REQUESTS=str(self.requests), CPU='aarch64')
        self.command('uname', 'echo "$CPU"')
        self.command('hexdump', 'printf "%s" "${ELF_HEADER:-7f454c460201}"')
        self.command('head', '''
case "$*" in
    *'/proc/self/exe'*) printf fixture ;;
    *) exec /usr/bin/head "$@" ;;
esac''')
        self.command('pidof', 'exit 1')
        if shutil.which('flock') is None:
            # macOS has flock(2), but does not ship the command-line utility.
            self.command('flock', '''
[ "$#" -eq 2 ] && [ "$1" = -n ] || exit 2
exec python3 - "$2" <<'PY'
import fcntl
import sys
try:
    fcntl.flock(int(sys.argv[1]), fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    sys.exit(1)
PY
''')
        self.command('curl', '''
while [ "$#" -gt 0 ]; do
    case "$1" in
        -o) out=$2; shift ;;
        https://*) url=$1 ;;
    esac
    shift
done
printf '%s\\n' "$url" >> "$REQUESTS"
case "$url" in
    */releases/latest) cat "$FIXTURES/latest"; exit ;;
    */main/version.txt) path=version.txt ;;
    */main/tools/package-install.sh) path=main/tools/package-install.sh ;;
    */releases/download/*) path=${url#*/releases/download/} ;;
    *) exit 22 ;;
esac
cp "$FIXTURES/$path" "$out"
''')
        for path in ('bin', 'sbin', 'etc/init.d'):
            (self.prefix / path).mkdir(parents=True)
        for name in ('iptables', 'iptables-restore', 'ip6tables'):
            self.executable(self.prefix / 'sbin' / name, 'exit 0')
        self.executable(self.prefix / 'etc/init.d/rc.unslung', 'exit 0')
        (self.mirror / 'version.txt').write_text('1.2.3\n')
        self.latest_release('v1.2.3')

    def latest_release(self, tag):
        (self.mirror / 'latest').write_text(
            f'https://github.com/ordo-systems/keen-proxy/releases/tag/{tag}')

    def executable(self, path, script):
        path.write_text('#!/bin/sh\n' + script + '\n')
        path.chmod(0o755)

    def command(self, name, script):
        self.executable(self.commands / name, script)

    def url_boundary(self, trailer):
        return (
            'if [ "$#" -ne 3 ] || [ "$2" != -config ] || [ ! -f "$3" ]; then\n'
            '    echo rejected-url-args >&2\n'
            '    exit 2\n'
            'fi\n'
            'echo "queried -config $3" >> "$KEENPROXY_PREFIX/url-invocations"\n'
            + trailer
        )

    def release(self, tag, arch='arm64', lite=False, start=True, dry_run='exit 0',
                stop='rm -f "$state"', url=None):
        if url is None:
            url = self.url_boundary(f"echo '{ACCESS_URL}'\nexit 0\n")
        folder = self.mirror / tag
        folder.mkdir()
        asset = f'keenproxy-{"lite-" if lite else ""}linux-{arch}'
        script = (
            '#!/bin/sh\n'
            f'# {tag}\n'
            'if [ "$1" = --key ]; then echo leaked-panel-token; exit 0; fi\n'
            f'if [ "$1" = --fixture-start ]; then exit {0 if start else 1}; fi\n'
            'if [ "$1" = --url ]; then\n'
            + url +
            'fi\n'
            + dry_run + '\n'
        )
        (folder / asset).write_text(script)
        (folder / 'install.sh').write_bytes((ROOT / 'tools/install.sh').read_bytes())
        self.executable(folder / 'S99keenproxy', f'''# KeenProxy Entware service
state="$KEENPROXY_PREFIX/running"
test -n "${{KEENPROXY_SERVICE_LOCK_TOKEN:-}}" || exit 1
case "$1" in
    start) "$KEENPROXY_PREFIX/bin/keenproxy" --fixture-start && touch "$state" ;;
    check) test -f "$state" ;;
    stop) {stop} ;;
    *) exit 2 ;;
esac''')
        self.write_checksums(folder)
        return folder / asset

    def write_checksums(self, folder):
        (folder / 'SHA256SUMS').write_text(''.join(
            f'{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n'
            for p in sorted(folder.iterdir()) if p.name != 'SHA256SUMS'))

    def install(self, *args):
        # Existing installer fixtures cover the raw transaction explicitly.
        # Legacy worker/panel argv must keep its real shape without a synthetic
        # --raw flag, so omitted --lite still selects the Full target there.
        legacy = any(arg in ('--expect-current', '--expect-variant', '--no-pkg-install',
                             '--require-guard', '--without-trusttunnel') for arg in args)
        if self.bootstrap_script.resolve() == (ROOT / 'tools/bootstrap.sh').resolve() and not legacy:
            args = ('--raw', *args)
        return self.bootstrap(*args)

    def bootstrap(self, *args, shell='sh'):
        with self.bootstrap_script.open('rb') as script:
            return subprocess.run([shell, '-s', '--', *args],
                                  stdin=script, env=self.env, capture_output=True,
                                  text=True, timeout=20)

    def private_bootstrap(self, package_default, installer_sha=None, name=None):
        script = (ROOT / 'tools/bootstrap.sh').read_text()
        script, count = re.subn(r'(?m)^package_default=[01]$',
                                f'package_default={package_default}', script)
        self.assertEqual(count, 1)
        if installer_sha is not None:
            script, count = re.subn(r'(?m)^package_installer_sha256=\S+$',
                                    f'package_installer_sha256={installer_sha}', script)
            self.assertEqual(count, 1)
        path = self.root / (name or f'bootstrap-{package_default}.sh')
        path.write_text(script)
        return path

    def package_installer(self, body='echo fixture-installer "$*" >> "$KEENPROXY_PREFIX/installer-calls"'):
        path = self.mirror / 'main/tools/package-install.sh'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('#!/bin/sh\n' + body + '\n')
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def add_package_assets(self, tag, *, files=None):
        folder = self.mirror / tag
        defaults = {
            'keenproxy.pem': b'fixture pem key\n',
            'keenproxy.pub': b'fixture usign key\n',
            'Packages.gz': b'fixture package index\n',
            'Packages.rsa': b'fixture rsa signature\n',
            'Packages.sig': b'fixture usign signature\n',
        }
        if files is not None:
            defaults.update(files)
        for name, content in defaults.items():
            path = folder / name
            if not path.exists():
                path.write_bytes(content)
        self.write_checksums(folder)
        return folder

    def install_without_system_flock(self, *args, packaged, busybox=False):
        flock = shutil.which('flock', path=self.env['PATH'])
        self.command('busybox', '''
case "$1" in
    --list) echo flock ;;
    flock) shift; exec "$FIXTURE_FLOCK" "$@" ;;
    *) exit 127 ;;
esac''' if busybox else 'exit 127')
        # Hide only the system flock, so the real bootstrap can find the
        # packaged command once the isolated package manager installs it.
        preamble = '''
command() {
    if [ "$*" = '-v flock' ] && [ ! -x "$PACKAGED_FLOCK" ]; then return 1; fi
    builtin command "$@"
}
'''
        return subprocess.run(
            ['bash', '-s', '--', *args], input=preamble + self.bootstrap_script.read_text(),
            env=dict(self.env, FIXTURE_FLOCK=flock, PACKAGED_FLOCK=str(self.prefix / packaged)),
            capture_output=True, text=True, timeout=20)

    @property
    def binary(self):
        return self.prefix / 'bin/keenproxy'

    @property
    def config(self):
        return self.prefix / 'etc/keenproxy/config.yaml'

    @property
    def service(self):
        return self.prefix / 'etc/init.d/S99keenproxy'

    def token_command(self):
        return f"'{self.binary}' --key -config '{self.config}'"

    def assert_panel_access(self, result, url=ACCESS_URL):
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(
            f'Access URL: {url}\n'
            f'Retrieve existing panel token: {self.token_command()}\n',
            result.stdout)
        self.assertNotIn('0.0.0.0', result.stdout)
        self.assertNotIn('leaked-panel-token', result.stdout + result.stderr)
        self.assertNotIn('rejected-url-args', result.stdout + result.stderr)

    def assert_url_queries(self, count):
        recorded = (self.prefix / 'url-invocations').read_text().splitlines()
        self.assertEqual(recorded, [f'queried -config {self.config}'] * count)

    def assert_interrupted_install_recovers(self, staging, *, offline_retry=False):
        first = self.release('v1.2.3')
        self.assert_panel_access(self.install())
        candidate = self.release('v1.2.4')
        candidate.write_text(candidate.read_text().replace(
            'if [ "$1" = --fixture-start ]; then', '''
if [ "$1" = --fixture-start ] && [ -n "${START_GATE:-}" ]; then
    touch "$START_READY"
    read -r proceed < "$START_GATE" || exit 1
    # A daemon detached by an old controller must not inherit either lock.
    sleep 30 </dev/null >/dev/null 2>&1 &
    printf '%s\\n' "$!" > "$START_READY.daemon"
fi
if [ "$1" = --fixture-start ]; then'''))
        self.write_checksums(candidate.parent)
        gate = self.root / 'startup-gate'
        os.mkfifo(gate)
        gate_fd = os.open(gate, os.O_RDWR)
        self.addCleanup(os.close, gate_fd)
        args = ('--version', 'v1.2.4')
        flock = Path(shutil.which('flock', path=self.env['PATH']))
        if flock == self.commands / 'flock':
            flock = flock.rename(self.commands / 'fixture-flock')
        self.env['REAL_FLOCK'] = str(flock)
        self.command('flock', '''
exec python3 -c '
import os
import sys
if sys.argv[3] == "9" and "LOCK_HOLDER_PID_FILE" in os.environ:
    with open(os.environ["LOCK_HOLDER_PID_FILE"], "w") as out:
        print(os.getppid(), file=out)
os.execv(sys.argv[1], sys.argv[1:])
' "$REAL_FLOCK" "$@"
''')

        def attempt_output(proc, timeout=None):
            if timeout is not None:
                proc.wait(timeout=timeout)
            return (proc.fixture_stdout.read_text(),
                    proc.fixture_stderr.read_text())

        @contextmanager
        def attempt(label):
            ready = self.root / label
            stdout_path = self.root / f'{label}.stdout'
            stderr_path = self.root / f'{label}.stderr'
            with open(stdout_path, 'wb') as out, open(stderr_path, 'wb') as err:
                with self.bootstrap_script.open('rb') as script:
                    proc = subprocess.Popen(
                        ['sh', '-s', '--', *args], env=dict(
                            self.env, START_GATE=str(gate), START_READY=str(ready),
                            LOCK_HOLDER_PID_FILE=str(ready.with_suffix('.pid'))),
                        stdin=script, stdout=out, stderr=err,
                        start_new_session=True)
            proc.fixture_stdout = stdout_path
            proc.fixture_stderr = stderr_path
            try:
                yield proc, ready
            finally:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait(timeout=5)

        def wait_until(condition):
            deadline = time.monotonic() + 5
            while not condition():
                if time.monotonic() >= deadline:
                    self.fail('installer did not reach the startup gate')
                time.sleep(0.01)

        lock = self.prefix / 'var/lock/keenproxy-install.lock'
        service_lock = self.prefix / 'var/run/keenproxy/action.lock'
        with attempt('interrupted') as (proc, ready):
            wait_until(lambda: ready.exists() or proc.poll() is not None)
            self.assertTrue(ready.exists())
            with self.assertRaises(FileExistsError):
                lock.mkdir()  # The acquisition used by historical releases.
            with self.assertRaises(FileExistsError):
                service_lock.mkdir()
            requests = self.requests.read_bytes()
            blocked = self.install('--version', 'v1.2.3')
            self.assertNotEqual(blocked.returncode, 0)
            self.assertIn('installer lock is in use', blocked.stderr)
            self.assertEqual(self.requests.read_bytes(), requests)
            # Kill just the transaction shell, not its waiting service wrapper.
            os.kill(int(ready.with_suffix('.pid').read_text()), signal.SIGKILL)
            self.assertNotEqual(proc.wait(timeout=5), 0)
            fd = os.open(service_lock.parent / ACTION_GATE, os.O_RDONLY)
            try:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(fd)
            blocked = self.install('--version', 'v1.2.3')
            self.assertNotEqual(blocked.returncode, 0)
            self.assertIn('installer lock is in use', blocked.stderr)
            self.assertEqual(self.requests.read_bytes(), requests)

        self.assertTrue(lock.is_symlink())
        self.assertEqual(os.readlink(service_lock), f'{ACTION_GATE}/action.lock')
        (work,) = (self.prefix / staging).glob('keenproxy-release.*')
        backup = work / 'previous' / self.binary.relative_to(self.prefix)
        self.assertEqual(backup.read_bytes(), first.read_bytes())

        if offline_retry:
            self.command('curl', '''
lock="$KEENPROXY_PREFIX/var/run/keenproxy/action.lock"
[ ! -e "$lock" ] && [ ! -L "$lock" ] || exit 99
flock -n 8 8< "${lock%/*}/.keenproxy-action-v1" || exit 98
echo 'fixture network unreachable' >&2
exit 6''')
            historical = work.resolve() / '.keenproxy-install-v1/action.lock'
            historical.mkdir(parents=True)
            for target in (None, historical):
                with self.subTest(historical=target is not None):
                    if target is not None:
                        service_lock.symlink_to(target)
                    offline = self.install(*args)
                    self.assertNotEqual(offline.returncode, 0)
                    self.assertIn('fixture network unreachable', offline.stderr)
                    # The old controller can act even though fetching failed.
                    service_lock.mkdir()
                    service_lock.rmdir()
                    self.assertFalse(lock.is_symlink())
                    self.assertEqual(backup.read_bytes(), first.read_bytes())
            return

        with attempt('recover-a') as a, attempt('recover-b') as b:
            wait_until(lambda: any(ready.exists() and other.poll() is not None
                                   for (_, ready), (other, _) in ((a, b), (b, a))))
            (winner, ready), (loser, _) = (a, b) if a[1].exists() else (b, a)
            self.assertNotEqual(loser.wait(timeout=5), 0)
            self.assertIn('installer lock is in use', attempt_output(loser)[1])
            os.write(gate_fd, b'continue\n')
            stdout, stderr = attempt_output(winner, timeout=5)
            self.assert_panel_access(subprocess.CompletedProcess(winner.args, winner.returncode, stdout, stderr))
            os.kill(int(ready.with_suffix('.daemon').read_text()), 0)
            self.assert_panel_access(self.install(*args))  # The detached process is still alive.

        self.assertFalse(lock.exists())
        self.assertFalse(service_lock.exists())
        self.assertEqual(self.binary.read_bytes(), candidate.read_bytes())
        self.assertEqual(backup.read_bytes(), first.read_bytes())


class BootstrapPrivilegeTest(unittest.TestCase):
    def test_system_prefix_requires_verified_root(self):
        # Run the real preflight without touching host /opt or starting installation.
        preamble = r'''
function [ {
    if [[ "$*" == '-x /opt/etc/init.d/rc.unslung ]' ]]; then return 0; fi
    builtin [ "$@"
}
command() {
    if [[ "$*" == '-v pidof' ]]; then return 1; fi
    builtin command "$@"
}
'''
        script = preamble + (ROOT / 'tools/bootstrap.sh').read_text()
        env = dict(os.environ, KEENPROXY_PLATFORM='entware', KEENPROXY_PREFIX='/opt')
        root_required = 'run this script as root'
        uid_unknown = 'cannot determine effective UID'
        for name, id_command, busybox_command, expected in (
            ('standalone root', 'echo 0', 'echo 1000', 'missing dependency: pidof'),
            ('BusyBox root', 'return 127', 'echo 0', 'missing dependency: pidof'),
            ('standalone nonroot', 'echo 1000', 'echo 0', root_required),
            ('BusyBox nonroot', 'return 127', 'echo 1000', root_required),
            ('both unavailable', 'return 127', 'return 127', uid_unknown),
            ('invalid output', 'echo unknown', 'echo 0', f'{uid_unknown}: invalid id output'),
        ):
            with self.subTest(name=name):
                functions = (
                    f'id() {{ [[ "$*" == "-u" ]] || return 2; {id_command}; }}\n'
                    f'busybox() {{ [[ "$*" == "id -u" ]] || return 2; {busybox_command}; }}\n'
                )
                result = subprocess.run(['bash', '-s', '--'], input=functions + script,
                                        env=env, capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertTrue(result.stderr.strip().startswith(f'KeenProxy: {expected}'),
                                result.stderr)


class BootstrapTest(BootstrapFixture):
    @property
    def release_record(self):
        return self.prefix / 'share/keenproxy/release'

    def assert_release(self, current, previous='', variant='full'):
        self.assertEqual(self.release_record.read_text(),
                         f'current {current}\nprevious {previous}\nvariant {variant}\n')
        self.assertEqual(self.release_record.stat().st_mode & 0o777, 0o600)

    def test_interrupted_install_recovers_with_one_owner(self):
        self.assert_interrupted_install_recovers('tmp')

    def test_offline_retry_releases_interrupted_service_lock_and_keeps_backups(self):
        self.assert_interrupted_install_recovers('tmp', offline_retry=True)

    def test_installer_leaves_live_service_lock_unchanged(self):
        first = self.release('v1.2.3')
        self.assert_panel_access(self.install())
        self.release('v1.2.4')
        lock = self.prefix / 'var/run/keenproxy/action.lock'
        gate = lock.parent / ACTION_GATE
        target = f'{ACTION_GATE}/action.lock'
        fd = os.open(gate, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            lock.symlink_to(target)
            result = self.install('--version', 'v1.2.4')
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('service action already in progress', result.stderr)
            self.assertEqual(os.readlink(lock), target)
            self.assertEqual(self.binary.read_bytes(), first.read_bytes())
        finally:
            os.close(fd)

    def test_installer_respects_live_config_migration_then_recovers_its_lock(self):
        self.release('v1.2.3')
        lock = self.prefix / 'var/lock/keenproxy-install.lock'
        gate = lock.parent / '.keenproxy-install-v1'
        gate.mkdir(parents=True)
        fd = os.open(gate, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            lock.symlink_to(gate.name)
            result = self.install()
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('installer lock is in use', result.stderr)
            self.assertEqual(os.readlink(lock), gate.name)
            self.assertFalse(self.requests.exists())
        finally:
            os.close(fd)

        self.assert_panel_access(self.install())
        self.assert_release('v1.2.3')

    def test_unrecognized_installer_lock_is_preserved(self):
        lock = self.prefix / 'var/lock/keenproxy-install.lock'
        lock.parent.mkdir(parents=True)
        target = '.keenproxy-install-v1/keenproxy-install.lock\n'
        lock.symlink_to(target)
        result = self.install('--version', 'v1.2.3')
        self.assertIn('installer lock is in use or unrecognized', result.stderr)
        self.assertEqual(os.readlink(lock), target)
        self.assertFalse(self.requests.exists())

    def test_unrecognized_service_lock_markers_are_preserved(self):
        self.release('v1.2.3')
        self.assert_panel_access(self.install())
        lock = self.prefix / 'var/run/keenproxy/action.lock'
        nested = (self.prefix / 'tmp').resolve() / 'keenproxy-release.abc/de/.keenproxy-install-v1/action.lock'
        for target in (str(nested), f'{ACTION_GATE}/action.lock\n'):
            with self.subTest(target=target):
                lock.symlink_to(target)
                try:
                    result = self.install('--uninstall')
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('service action already in progress', result.stderr)
                    self.assertEqual(os.readlink(lock), target)
                    self.assert_release('v1.2.3')
                finally:
                    lock.unlink()

    def test_service_lock_rejects_linked_inner_directories(self):
        state = self.prefix / 'var/run/keenproxy'
        lock = state / 'action.lock'
        foreign = self.root / 'foreign-lock'
        foreign.mkdir()
        for directory in (state / ACTION_GATE, state / ACTION_GATE / 'action.lock'):
            with self.subTest(directory=directory):
                directory.parent.mkdir(parents=True, exist_ok=True)
                directory.symlink_to(foreign)
                lock.symlink_to(f'{ACTION_GATE}/action.lock')
                try:
                    result = self.install('--uninstall')
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('service action already in progress', result.stderr)
                    self.assertEqual(os.readlink(lock), f'{ACTION_GATE}/action.lock')
                    self.assertEqual(os.readlink(directory), str(foreign))
                    self.assertFalse(list(foreign.iterdir()))
                finally:
                    lock.unlink()
                    directory.unlink()

    def test_panel_arguments_with_only_busybox_flock(self):
        self.release('v1.2.3')
        self.assert_panel_access(self.install())
        self.release('v1.2.4')
        result = self.install_without_system_flock(
            '--version', 'v1.2.4', '--expect-current', 'v1.2.3', '--expect-variant', 'full',
            packaged='bin/flock', busybox=True)
        self.assert_panel_access(result)
        self.assert_release('v1.2.4', 'v1.2.3')

    def test_entware_provisions_missing_flock_on_update(self):
        self.release('v1.2.3')
        self.assert_panel_access(self.install())
        self.release('v1.2.4')
        self.executable(self.prefix / 'bin/opkg', '''
case "$*" in *' status keenproxy'|*' status keenproxy-lite') exit 0 ;; esac
printf '%s\\n' "$*" >> "$KEENPROXY_PREFIX/package-calls"
case "$*" in
    update) exit 0 ;;
    'install flock') ln -s "$FIXTURE_FLOCK" "$PACKAGED_FLOCK" ;;
    *) exit 2 ;;
esac''')
        result = self.install_without_system_flock(
            '--version', 'v1.2.4', '--expect-current', 'v1.2.3', '--expect-variant', 'full',
            packaged='bin/flock')
        self.assert_panel_access(result)
        self.assert_release('v1.2.4', 'v1.2.3')
        self.assertEqual((self.prefix / 'package-calls').read_text().splitlines(), ['update', 'install flock'])

    def test_standalone_install_provisions_missing_iptables(self):
        for name in ('iptables', 'iptables-restore'):
            (self.prefix / 'sbin' / name).unlink()
        self.executable(self.prefix / 'bin/opkg', '''
case "$*" in *' status keenproxy'|*' status keenproxy-lite') exit 0 ;; esac
printf '%s\\n' "$*" >> "$KEENPROXY_PREFIX/package-calls"
case "$*" in
    update) exit 0 ;;
    'install iptables')
        for tool in iptables iptables-restore; do
            printf '#!/bin/sh\\nexit 0\\n' > "$KEENPROXY_PREFIX/sbin/$tool"
            chmod 755 "$KEENPROXY_PREFIX/sbin/$tool"
        done ;;
    *) exit 2 ;;
esac''')
        first = self.release('v1.2.3')
        result = self.install()
        self.assert_panel_access(result)
        self.assertEqual(self.binary.read_bytes(), first.read_bytes())
        self.assertEqual((self.prefix / 'package-calls').read_text().splitlines(), ['update', 'install iptables'])

    def test_managed_update_refuses_to_install_missing_flock(self):
        first = self.release('v1.2.3', stop='touch "$KEENPROXY_PREFIX/service-stopped"; rm -f "$state"')
        self.assert_panel_access(self.install())
        self.release('v1.2.4')
        self.executable(self.prefix / 'bin/opkg', '''
case "$*" in *' status keenproxy'|*' status keenproxy-lite') exit 0 ;; esac
printf '%s\\n' "$*" >> "$KEENPROXY_PREFIX/package-calls"
exit 0''')
        result = self.install_without_system_flock(
            '--version', 'v1.2.4', '--expect-current', 'v1.2.3', '--expect-variant', 'full',
            '--no-pkg-install', packaged='bin/flock')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('flock', result.stderr)
        self.assertIn('opkg install flock', result.stderr)
        self.assertFalse((self.prefix / 'package-calls').exists())
        self.assertFalse((self.prefix / 'service-stopped').exists())
        self.assertTrue((self.prefix / 'running').exists())
        self.assertEqual(self.binary.read_bytes(), first.read_bytes())
        self.assert_release('v1.2.3')

    def test_managed_update_refuses_to_install_missing_iptables(self):
        first = self.release('v1.2.3', stop='touch "$KEENPROXY_PREFIX/service-stopped"; rm -f "$state"')
        self.assert_panel_access(self.install())
        (self.prefix / 'sbin/iptables').unlink()
        self.release('v1.2.4')
        self.executable(self.prefix / 'bin/opkg', '''
case "$*" in *' status keenproxy'|*' status keenproxy-lite') exit 0 ;; esac
printf '%s\\n' "$*" >> "$KEENPROXY_PREFIX/package-calls"
exit 0''')
        result = self.install(
            '--version', 'v1.2.4', '--expect-current', 'v1.2.3', '--expect-variant', 'full',
            '--no-pkg-install')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('iptables', result.stderr)
        self.assertIn('opkg install iptables', result.stderr)
        self.assertFalse((self.prefix / 'package-calls').exists())
        self.assertFalse((self.prefix / 'service-stopped').exists())
        self.assertTrue((self.prefix / 'running').exists())
        self.assertEqual(self.binary.read_bytes(), first.read_bytes())
        self.assert_release('v1.2.3')

    def test_managed_update_succeeds_with_no_pkg_install_when_prerequisites_present(self):
        self.release('v1.2.3')
        self.assert_panel_access(self.install())
        self.release('v1.2.4')
        self.executable(self.prefix / 'bin/opkg', '''
case "$*" in *' status keenproxy'|*' status keenproxy-lite') exit 0 ;; esac
printf '%s\\n' "$*" >> "$KEENPROXY_PREFIX/package-calls"
exit 1''')
        result = self.install(
            '--version', 'v1.2.4', '--expect-current', 'v1.2.3', '--expect-variant', 'full',
            '--no-pkg-install')
        self.assert_panel_access(result)
        self.assert_release('v1.2.4', 'v1.2.3')
        self.assertFalse((self.prefix / 'package-calls').exists())

    def test_uninstall_rejects_no_pkg_install(self):
        result = self.install('--uninstall', '--no-pkg-install')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('--uninstall cannot be combined', result.stderr)

    def test_release_bootstrap_fallback_carries_no_pkg_install_and_refuses_missing_iptables(self):
        first = self.release('v1.2.3', stop='touch "$KEENPROXY_PREFIX/service-stopped"; rm -f "$state"')
        self.assert_panel_access(self.install())
        (self.prefix / 'sbin/iptables').unlink()
        self.executable(self.prefix / 'bin/opkg', '''
case "$*" in *' status keenproxy'|*' status keenproxy-lite') exit 0 ;; esac
printf '%s\\n' "$*" >> "$KEENPROXY_PREFIX/package-calls"
exit 0''')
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
            '--version', 'v1.2.4', '--expect-current', 'v1.2.3', '--expect-variant', 'full',
            '--no-pkg-install')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('retrying with the bootstrap from release v1.2.4', result.stderr)
        self.assertIn('opkg install iptables', result.stderr)
        self.assertFalse((self.prefix / 'package-calls').exists())
        self.assertFalse((self.prefix / 'service-stopped').exists())
        self.assertTrue((self.prefix / 'running').exists())
        self.assertEqual(self.binary.read_bytes(), first.read_bytes())
        self.assert_release('v1.2.3')

    def test_release_bootstrap_fallback_stops_when_old_bootstrap_rejects_no_pkg_install(self):
        first = self.release('v1.2.3', stop='touch "$KEENPROXY_PREFIX/service-stopped"; rm -f "$state"')
        self.assert_panel_access(self.install())
        self.executable(self.prefix / 'bin/opkg', '''
case "$*" in *' status keenproxy'|*' status keenproxy-lite') exit 0 ;; esac
printf '%s\\n' "$*" >> "$KEENPROXY_PREFIX/package-calls"
exit 0''')
        folder = self.release('v0.10.2').parent
        (folder / 'install.sh').write_text('exit 17\n')
        (folder / 'bootstrap.sh').write_text('''
set -eu
printf '%s\\n' "$*" >> "$KEENPROXY_PREFIX/fallback-calls"
for arg do
    if [ "$arg" = --no-pkg-install ]; then
        echo 'KeenProxy: unknown option: --no-pkg-install' >&2
        exit 1
    fi
done
echo 'unexpected retry without --no-pkg-install' >&2
exit 0
''')
        self.write_checksums(folder)
        result = self.install(
            '--version', 'v0.10.2', '--expect-current', 'v1.2.3', '--expect-variant', 'full',
            '--no-pkg-install')
        self.assertNotEqual(result.returncode, 0)
        calls = (self.prefix / 'fallback-calls').read_text().splitlines()
        self.assertEqual(len(calls), 1, calls)
        self.assertIn('--no-pkg-install', calls[0])
        self.assertIn('--no-pkg-install', result.stderr)
        self.assertIn('manually', result.stderr)
        self.assertFalse((self.prefix / 'package-calls').exists())
        self.assertFalse((self.prefix / 'service-stopped').exists())
        self.assertTrue((self.prefix / 'running').exists())
        self.assertEqual(self.binary.read_bytes(), first.read_bytes())
        self.assert_release('v1.2.3')

    def test_release_bootstrap_recovers_staging_failure_once(self):
        self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        asset = self.release('v0.10.2', lite=True)
        folder = asset.parent
        (folder / 'install.sh').write_text('exit 17\n')
        (folder / 'bootstrap.sh').write_text('''
set -eu
test "$*" = '--version v0.10.2 --expect-current v1.2.3 --lite --require-guard --without-trusttunnel'
test -f "$KEENPROXY_PREFIX/running"
lock="$KEENPROXY_PREFIX/var/lock/keenproxy-install.lock"
mkdir "$lock"
rmdir "$lock"
printf '%s\\n' "$*" >> "$KEENPROXY_PREFIX/fallback"
''')
        self.write_checksums(folder)
        result = self.bootstrap('--version', 'v0.10.2', '--expect-current', 'v1.2.3',
                                '--lite', '--require-guard', '--without-trusttunnel', shell='bash')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len((self.prefix / 'fallback').read_text().splitlines()), 1)
        self.assert_release('v1.2.3')

    def test_unsupported_architecture_delegates_to_release_bootstrap(self):
        folder = self.release('v0.10.2').parent
        (folder / 'bootstrap.sh').write_text('test "$*" = "--version v0.10.2 --raw"\n')
        self.write_checksums(folder)
        self.env['CPU'] = 'unsupported'
        # An inherited asset name must not act as a cleanup path.
        self.env['asset'] = 'bootstrap.sh'
        result = self.install('--version', 'v0.10.2')
        self.assertEqual(result.returncode, 0, result.stderr)
        requests = self.requests.read_text().splitlines()
        self.assertEqual(len(requests), 2)
        self.assertTrue(requests[-1].endswith('/v0.10.2/bootstrap.sh'))

    def test_checked_release_bootstrap_completes_install(self):
        folder = self.release(
            'v0.10.2', dry_run='''
if [ -f "$KEENPROXY_PREFIX/preflight-attempted" ]; then
    test -z "${KEENPROXY_BOOTSTRAP_RETRY+x}" &&
        test "$(find "$KEENPROXY_PREFIX/tmp" -name keenproxy-linux-arm64 | wc -l)" -eq 1
    exit $?
fi
touch "$KEENPROXY_PREFIX/preflight-attempted"
exit 1
''').parent
        (folder / 'bootstrap.sh').write_bytes(self.bootstrap_script.read_bytes())
        self.write_checksums(folder)
        result = self.install('--version', 'v0.10.2')
        self.assert_panel_access(result)
        self.assert_release('v0.10.2')
        self.assertTrue((self.prefix / 'running').exists())
        self.assertFalse((self.prefix / 'var/lock/keenproxy-install.lock').exists())

    def test_bad_fallback_checksum_is_not_executed(self):
        folder = self.release('v0.10.2', dry_run='exit 1').parent
        script = folder / 'bootstrap.sh'
        script.write_text('exit 0\n')
        self.write_checksums(folder)
        script.write_text('touch "$KEENPROXY_PREFIX/unverified-script-ran"\n')
        result = self.install('--version', 'v0.10.2')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('SHA256 mismatch for bootstrap.sh', result.stderr)
        self.assertFalse((self.prefix / 'unverified-script-ran').exists())
        self.assertFalse(self.binary.exists())

    def test_fallback_failure_does_not_loop_or_mask_error(self):
        folder = self.release('v0.10.2', dry_run='exit 1').parent
        (folder / 'bootstrap.sh').write_bytes(self.bootstrap_script.read_bytes())
        self.write_checksums(folder)
        self.latest_release('v0.10.2')
        result = self.install()
        self.assertNotEqual(result.returncode, 0)
        requests = self.requests.read_text().splitlines()
        self.assertEqual(sum(url.endswith('/v0.10.2/bootstrap.sh') for url in requests), 1)
        self.assertEqual(sum(url.endswith('/releases/latest') for url in requests), 1)
        self.assertFalse((self.prefix / 'var/lock/keenproxy-install.lock').exists())
        self.assertEqual(list((self.prefix / 'tmp').glob('keenproxy-release.*')), [])
        self.assertFalse(self.binary.exists())

    def test_uninstall_authenticates_with_historical_controller(self):
        self.release('v1.2.3')
        self.assert_panel_access(self.install())
        shutil.copyfile(ROOT / 'test/install/fixtures/S99keenproxy-v0.9.1', self.service)
        pidfile = self.prefix / 'var/run/keenproxy/pid'
        pidfile.write_text('4242\n')
        # Simulate the old daemon exiting after the status check but before
        # stop, so the real historical script can exercise its token check.
        self.command('readlink', '''
case "$*" in
    /proc/4242/exe)
        seen="$KEENPROXY_PREFIX/seen-old-daemon"
        [ ! -e "$seen" ] || exit 1
        touch "$seen"
        printf '%s\\n' "$KEENPROXY_PREFIX/bin/keenproxy" ;;
    "-f $KEENPROXY_PREFIX/bin/keenproxy") printf '%s\\n' "$KEENPROXY_PREFIX/bin/keenproxy" ;;
    *) exec /usr/bin/readlink "$@" ;;
esac''')
        result = self.install('--uninstall')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(pidfile.exists())
        self.assertFalse(self.service.exists())

    def test_uninstall_stops_service_and_preserves_settings_without_network(self):
        self.release('v0.9.3')
        self.bootstrap_script = ROOT / 'test/install/fixtures/bootstrap-external-client.sh'
        installed = self.install('--version', 'v0.9.3', '--without-trusttunnel')
        self.assertEqual(installed.returncode, 0, installed.stderr)
        self.bootstrap_script = ROOT / 'tools/bootstrap.sh'
        token = self.config.with_name('token')
        token.write_text('test token\n')
        self.config.write_text('schema_version: 1\n# local settings\n')
        client = self.prefix / 'bin/trusttunnel_client'
        self.executable(client, 'exit 0')
        before = self.requests.read_bytes()
        self.command('curl', 'echo attempted >> "$REQUESTS"; exit 6')
        self.executable(self.prefix / 'bin/opkg', '''
case "$*" in *' status keenproxy'|*' status keenproxy-lite') exit 0 ;; esac
touch "$KEENPROXY_PREFIX/unexpected-opkg"; exit 1''')
        lock = self.prefix / 'var/lock/keenproxy-install.lock'
        action_lock = self.prefix / 'var/run/keenproxy/action.lock'
        installer_target = '.keenproxy-install-v1/keenproxy-install.lock'
        action_target = str((self.prefix / 'tmp').resolve() / 'keenproxy-release.abcdef/.keenproxy-install-v1/action.lock')
        for path, target in ((lock, None), (lock, installer_target),
                             (action_lock, None), (action_lock, action_target),
                             (action_lock, f'{ACTION_GATE}/action.lock')):
            with self.subTest(path=path, target=target):
                if target is not None:
                    path.symlink_to(target)
                else:
                    path.mkdir()
                try:
                    result = self.install_without_system_flock('--uninstall', packaged='bin/flock')
                    self.assertNotEqual(result.returncode, 0)
                    self.assertTrue(self.binary.exists())
                    self.assertTrue((self.prefix / 'running').exists())
                    if target is not None:
                        self.assertEqual(os.readlink(path), target)
                    else:
                        self.assertTrue(path.is_dir())
                finally:
                    if target is not None:
                        path.unlink()
                    else:
                        path.rmdir()
        self.env['CPU'] = 'unsupported'
        for _ in range(2):
            result = self.install_without_system_flock('--uninstall', packaged='bin/flock')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse((self.prefix / 'running').exists())
            self.assertFalse(self.binary.exists())
            self.assertFalse(self.service.exists())
            self.assertFalse(self.release_record.exists())
            self.assertEqual(token.read_text(), 'test token\n')
            self.assertNotIn('test token', result.stdout + result.stderr)
            self.assertNotIn('Access URL:', result.stdout)
            self.assertIn('# local settings', self.config.read_text())
            self.assertTrue(client.exists())
        self.assertEqual(self.requests.read_bytes(), before)
        self.assertFalse((self.prefix / 'unexpected-opkg').exists())

    def test_uninstall_removes_owned_netfilter_hook_left_by_dead_process(self):
        self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        hook = self.netfilter_hook()
        (self.prefix / 'running').unlink()

        result = self.bootstrap('--uninstall')

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(hook.exists())

    def test_uninstall_removes_owned_hook_after_an_earlier_uninstall(self):
        hook = self.netfilter_hook()

        result = self.bootstrap('--uninstall')

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(hook.exists())

    def test_uninstall_keeps_foreign_netfilter_hooks(self):
        hook = self.netfilter_hook()
        foreign = '#!/bin/sh\n# operator netfilter hook\n'
        hook.write_text(foreign)
        self.assertEqual(self.bootstrap('--uninstall').returncode, 0)
        self.assertEqual(hook.read_text(), foreign)

        hook.unlink()
        target = self.root / 'operator-hook'
        target.write_text('#!/bin/sh\n# keenproxy-netfilter-hook-v1\n')
        hook.symlink_to(target)
        self.assertEqual(self.bootstrap('--uninstall').returncode, 0)
        self.assertTrue(hook.is_symlink())
        self.assertTrue(target.exists())

    def test_uninstall_keeps_owned_hook_while_unmanaged_process_runs(self):
        hook = self.netfilter_hook()
        self.command('pidof', 'exit 0')

        result = self.bootstrap('--uninstall')

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('unmanaged process', result.stderr)
        self.assertTrue(hook.exists())

    def netfilter_hook(self):
        hook = self.prefix / 'etc/ndm/netfilter.d/99-keenproxy.sh'
        hook.parent.mkdir(parents=True)
        self.executable(hook, '# keenproxy-netfilter-hook-v1\nexit 0')
        return hook

    def test_uninstall_refuses_an_unmanaged_binary(self):
        self.executable(self.binary, 'echo old')
        result = self.bootstrap('--uninstall')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('unmanaged', result.stderr)
        self.assertIn('echo old', self.binary.read_text())
        self.assertFalse(self.requests.exists())

    def test_uninstall_preserves_installation_when_stop_fails(self):
        binary = self.release('v1.2.3', stop='exit 1')
        self.assertEqual(self.install().returncode, 0)
        hook = self.netfilter_hook()
        result = self.bootstrap('--uninstall')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('did not stop', result.stderr)
        self.assertTrue(hook.exists())
        self.assertEqual(self.binary.read_bytes(), binary.read_bytes())
        self.assertTrue(self.service.exists())
        self.assertTrue((self.prefix / 'running').exists())

    def test_uninstall_rolls_back_a_partial_removal(self):
        binary = self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        service = self.service.read_bytes()
        self.command('rm', """
for path in "$@"; do
    [ "$path" != "$KEENPROXY_PREFIX/etc/init.d/S99keenproxy" ] || exit 1
done
exec /bin/rm "$@"
""")
        result = self.bootstrap('--uninstall')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('restoring the previous installation', result.stderr)
        self.assertEqual(self.binary.read_bytes(), binary.read_bytes())
        self.assertEqual(self.service.read_bytes(), service)
        self.assert_release('v1.2.3')
        self.assertTrue((self.prefix / 'running').exists())

    def test_uninstall_restores_hook_on_failed_removal(self):
        self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        hook = self.netfilter_hook()
        before = hook.read_bytes()
        self.command('rm', """
/bin/rm "$@" || exit
for path in "$@"; do
    [ "$path" != "$KEENPROXY_PREFIX/etc/ndm/netfilter.d/99-keenproxy.sh" ] || exit 1
done
""")

        result = self.bootstrap('--uninstall')

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('restoring the previous installation', result.stderr)
        self.assertTrue(self.service.exists())
        self.assertEqual(hook.read_bytes(), before)
        self.assertTrue((self.prefix / 'running').exists())

    def test_bootstrap_installs_starts_and_preserves_configuration_on_update(self):
        first = self.release('v1.2.3')
        result = self.install()
        self.assert_panel_access(result)
        self.assertEqual(self.binary.read_bytes(), first.read_bytes())
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o600)
        self.assert_release('v1.2.3')
        self.assertTrue((self.prefix / 'running').exists())
        self.assert_url_queries(1)
        self.config.write_text('schema_version: 1\n# user setting\n')
        token = self.config.with_name('token')
        token.write_text('test fixture\n')
        next_release = self.release('v1.2.4')
        self.latest_release('v1.2.4')
        for _ in range(2):
            result = self.install()
            self.assert_panel_access(result)
            self.assertNotIn('test fixture', result.stdout + result.stderr)
            self.assert_release('v1.2.4', 'v1.2.3')
        self.assertEqual(self.binary.read_bytes(), next_release.read_bytes())
        self.assertIn('# user setting', self.config.read_text())
        self.assertEqual(token.read_text(), 'test fixture\n')
        self.assert_url_queries(3)

    def test_https_access_url(self):
        url = 'https://[2001:db8::10]:8086'
        self.release('v1.2.3', url=self.url_boundary(f"echo '{url}'\nexit 0\n"))
        self.assert_panel_access(self.install(), url=url)
        self.assert_url_queries(1)

    def test_url_query_problems_keep_installation_and_hide_command_output(self):
        self.release('v1.2.3', url=self.url_boundary('echo synthetic-secret >&2\nexit 1\n'))
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('could not determine the panel access URL', result.stderr)
        self.assertNotIn('Access URL:', result.stdout)
        self.assertNotIn('synthetic-secret', result.stdout + result.stderr)
        self.assertNotIn('leaked-panel-token', result.stdout + result.stderr)
        self.assertIn(f'Retrieve existing panel token: {self.token_command()}\n', result.stdout)
        self.assertTrue((self.prefix / 'running').exists())
        self.assert_release('v1.2.3')
        self.assert_url_queries(1)
        self.release('v1.2.4', url=self.url_boundary('exit 0\n'))
        self.latest_release('v1.2.4')
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('could not determine the panel access URL', result.stderr)
        self.assertNotIn('Access URL:', result.stdout)
        self.assertNotIn('synthetic-secret', result.stdout + result.stderr)
        self.assertIn(f'Retrieve existing panel token: {self.token_command()}\n', result.stdout)
        self.assert_release('v1.2.4', 'v1.2.3')
        self.assertTrue((self.prefix / 'running').exists())
        self.assertEqual(self.binary.read_bytes(), (self.mirror / 'v1.2.4/keenproxy-linux-arm64').read_bytes())
        self.assert_url_queries(2)

    def test_existing_updater_can_install_a_native_release(self):
        release = self.release('v1.2.3')
        for script in (ROOT / 'tools/bootstrap.sh',
                       ROOT / 'test/install/fixtures/bootstrap-external-client.sh'):
            with self.subTest(script=script.name):
                self.bootstrap_script = script
                result = self.bootstrap('--without-trusttunnel')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.binary.read_bytes(), release.read_bytes())
                self.assertTrue((self.prefix / 'running').exists())
                self.assertFalse((self.prefix / 'bin/trusttunnel_client').exists())

    def test_historical_installer_does_not_fetch_external_client(self):
        # This fixture is the unchanged tools/install.sh from release v0.3.0.
        release = self.release('v0.3.0')
        (release.parent / 'install.sh').write_bytes(
            (ROOT / 'test/install/fixtures/install-external-client.sh').read_bytes())
        self.write_checksums(release.parent)
        for args in ((), ('--without-trusttunnel',)):
            with self.subTest(args=args):
                result = self.install('--version', 'v0.3.0', *args)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.binary.read_bytes(), release.read_bytes())
                self.assertTrue((self.prefix / 'running').exists())
                self.assertFalse((self.prefix / 'bin/trusttunnel_client').exists())
                self.assertNotIn('TrustTunnel/TrustTunnelClient',
                                 self.requests.read_text())

    def test_explicit_lite_version_skips_main(self):
        self.env['CPU'] = 'mipsel'
        release = self.release('v0.9.0', arch='mipsle', lite=True)
        result = self.install('--version', '0.9.0', '--lite')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.binary.read_bytes(), release.read_bytes())
        self.assert_release('v0.9.0', variant='lite')
        self.assertNotIn('/main/version.txt', self.requests.read_text())
        self.assertNotIn('/releases/latest', self.requests.read_text())

    def test_default_ignores_unpublished_main_version(self):
        stable = self.release('v1.2.3')
        (self.mirror / 'version.txt').write_text('1.2.4\n')

        self.assert_panel_access(self.install())
        self.assertEqual(self.binary.read_bytes(), stable.read_bytes())
        self.assertNotIn('/main/version.txt', self.requests.read_text())
        self.assertEqual(self.requests.read_text().count('/releases/latest'), 1)

    def test_default_rejects_unexpected_latest_redirect(self):
        self.release('v1.2.3')
        (self.mirror / 'latest').write_text('https://example.com/releases/tag/v1.2.3')

        result = self.install()

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('unexpected latest release URL', result.stderr)
        self.assertFalse(self.binary.exists())

    def test_bad_checksum_keeps_running_release(self):
        first = self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        corrupt = self.release('v1.2.4')
        (corrupt.parent / 'bootstrap.sh').write_text('exit 0\n')
        self.write_checksums(corrupt.parent)
        corrupt.write_text('bad download')
        result = self.install('--version', 'v1.2.4')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('SHA256', result.stderr)
        self.assertNotIn('/bootstrap.sh', self.requests.read_text())
        self.assertEqual(self.binary.read_bytes(), first.read_bytes())
        self.assertTrue((self.prefix / 'running').exists())

    def test_entware_update_waits_for_xtables_before_switching(self):
        first = self.release('v1.2.3', stop='''
cp "$REQUESTS" "$KEENPROXY_PREFIX/requests-before-stop"
touch "$KEENPROXY_PREFIX/stopped"
rm -f "$state"
''')
        self.assert_panel_access(self.install())
        second = self.release('v1.2.4')
        self.executable(self.prefix / 'sbin/iptables', '''
if [ "$*" != "-t nat -S" ]; then exit 0; fi
[ -f "$KEENPROXY_PREFIX/running" ] && [ ! -e "$KEENPROXY_PREFIX/stopped" ] || exit 1
case "$NAT_PROBE" in
    missing) echo 'Table does not exist' >&2; exit 3 ;;
    transient)
        if [ -e "$KEENPROXY_PREFIX/waited" ]; then
            echo 'NAT probe warning from iptables' >&2
            exit 0
        fi
        ;;
esac
echo 'Another app is currently holding the xtables lock. Perhaps you want to use the -w option?' >&2
exit 4
''')
        self.command('sleep', 'echo "$1" >> "$KEENPROXY_PREFIX/waited"')
        waited = self.prefix / 'waited'
        for state, error, delays in (
            ('busy', 'xtables lock remained busy', ['1', '1', '1']),
            ('missing', 'IPv4 NAT unavailable', []),
            ('transient', None, ['1']),
        ):
            with self.subTest(state=state):
                waited.unlink(missing_ok=True)
                self.env['NAT_PROBE'] = state
                result = self.install('--version', 'v1.2.4')
                if error is None:
                    self.assert_panel_access(result)
                    self.assertIn('NAT probe warning from iptables', result.stderr)
                    self.assertEqual(self.binary.read_bytes(), second.read_bytes())
                    self.assertTrue((self.prefix / 'stopped').exists())
                    before_stop = (self.prefix / 'requests-before-stop').read_text()
                    self.assertEqual(self.requests.read_text(), before_stop)
                    for asset in ('SHA256SUMS', 'keenproxy-linux-arm64', 'S99keenproxy', 'install.sh'):
                        self.assertIn(f'/releases/download/v1.2.4/{asset}',
                                      [url.removeprefix('https://github.com/ordo-systems/keen-proxy')
                                       for url in before_stop.splitlines()])
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(error, result.stderr)
                    self.assertFalse((self.prefix / 'stopped').exists())
                    self.assertEqual(self.binary.read_bytes(), first.read_bytes())
                self.assertTrue((self.prefix / 'running').exists())
                self.assertEqual(waited.read_text().splitlines() if waited.exists() else [], delays)

    def test_entware_preflight_rejects_changed_staged_binary(self):
        first = self.release('v1.2.3', stop='touch "$KEENPROXY_PREFIX/stopped"; rm -f "$state"')
        self.assert_panel_access(self.install())
        folder = self.release('v1.2.4').parent
        self.executable(folder / 'install.sh', '''
mkdir -p "$2/bin"
printf '#!/bin/sh\\nexit 0\\n' > "$4"
cp "$4" "$2/bin/keenproxy"
chmod 755 "$2/bin/keenproxy"
''')
        self.write_checksums(folder)

        result = self.install('--version', 'v1.2.4')

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('staged binary differs from the verified release', result.stderr)
        self.assertFalse((self.prefix / 'stopped').exists())
        self.assertEqual(self.binary.read_bytes(), first.read_bytes())
        self.assert_release('v1.2.3')

    def test_partial_rollback_retains_all_original_files(self):
        first = self.release('v1.2.3')
        self.assert_panel_access(self.install())
        service = self.service.read_bytes()
        release = self.release_record.read_bytes()
        self.release('v1.2.4', start=False)
        self.command('mv', '''
for path in "$@"; do target=$path; done
if [ "$target" = "$KEENPROXY_PREFIX/etc/init.d/S99keenproxy" ] &&
    [ -f "$KEENPROXY_PREFIX/controller-replaced" ]; then
    exit 1
elif [ "$target" = "$KEENPROXY_PREFIX/etc/init.d/S99keenproxy" ]; then
    touch "$KEENPROXY_PREFIX/controller-replaced"
fi
exec /bin/mv "$@"
''')

        result = self.install('--version', 'v1.2.4')

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('rollback failed; recovery files retained', result.stderr)
        (work,) = (self.prefix / 'tmp').glob('keenproxy-release.*')
        previous = work / 'previous'
        self.assertEqual((previous / 'bin/keenproxy').read_bytes(), first.read_bytes())
        self.assertEqual((previous / 'etc/init.d/S99keenproxy').read_bytes(), service)
        self.assertEqual((previous / 'share/keenproxy/release').read_bytes(), release)
        self.assertEqual(self.binary.read_bytes(), first.read_bytes())

    def test_failed_start_restores_previous_release(self):
        first = self.release('v1.2.3')
        installed = self.install()
        self.assert_panel_access(installed)
        before = (self.prefix / 'url-invocations').read_text()
        folder = self.release('v1.2.4', start=False).parent
        (folder / 'bootstrap.sh').write_text('exit 0\n')
        self.write_checksums(folder)
        result = self.install('--version', 'v1.2.4')
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn('/bootstrap.sh', self.requests.read_text())
        self.assertNotIn('Access URL:', result.stdout)
        self.assertNotIn('Retrieve existing panel token:', result.stdout)
        self.assertEqual((self.prefix / 'url-invocations').read_text(), before)
        self.assertEqual(self.binary.read_bytes(), first.read_bytes())
        self.assert_release('v1.2.3')
        self.assertTrue((self.prefix / 'running').exists())

    def test_expected_release_guards_updates_and_downgrades(self):
        first = self.release('v1.2.3')
        second = self.release('v1.2.4')
        self.assertEqual(self.install().returncode, 0)
        before = self.requests.read_bytes()
        for expected in ('v1.2.2', 'v1.2.3\nv1.2.2'):
            result = self.install('--version', 'v1.2.4', '--expect-current', expected)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(self.requests.read_bytes(), before)
            self.assertEqual(self.binary.read_bytes(), first.read_bytes())
            self.assert_release('v1.2.3')
        result = self.install('--version', 'v1.2.4', '--expect-current', 'v1.2.3')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.binary.read_bytes(), second.read_bytes())
        result = self.install('--version', 'v1.2.3', '--expect-current', 'v1.2.4')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.binary.read_bytes(), first.read_bytes())
        self.assert_release('v1.2.3', 'v1.2.4')

    def test_variant_switch_records_exact_previous_build_and_rejects_stale_job(self):
        first = self.release('v1.2.3')
        lite = self.release('v1.2.4', lite=True)
        self.assert_panel_access(self.install())
        self.assert_panel_access(self.install('--version', 'v1.2.4', '--lite'))
        self.assertEqual(self.binary.read_bytes(), lite.read_bytes())
        self.assertEqual(self.release_record.read_text(),
                         'current v1.2.4\nprevious v1.2.3\nvariant lite\nprevious_variant full\n')
        before = self.requests.read_bytes()
        result = self.install('--version', 'v1.2.3', '--expect-current', 'v1.2.4',
                              '--expect-variant', 'full')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('installed variant changed', result.stderr)
        self.assertEqual(self.requests.read_bytes(), before)
        self.assertEqual(self.binary.read_bytes(), lite.read_bytes())
        self.assert_panel_access(self.install('--version', 'v1.2.3', '--expect-current',
                                              'v1.2.4', '--expect-variant', 'lite'))
        self.assertEqual(self.binary.read_bytes(), first.read_bytes())
        self.assertEqual(self.release_record.read_text(),
                         'current v1.2.3\nprevious v1.2.4\nvariant full\nprevious_variant lite\n')
        same_tag_lite = first.with_name('keenproxy-lite-linux-arm64')
        same_tag_lite.write_bytes(first.read_bytes() + b'\n# lite\n')
        self.write_checksums(first.parent)
        self.assert_panel_access(self.install('--version', 'v1.2.3', '--lite'))
        self.assertEqual(self.binary.read_bytes(), same_tag_lite.read_bytes())
        self.assert_release('v1.2.3', 'v1.2.4', 'lite')

    def test_arm64_kernel_with_32_bit_userspace_selects_armv5_asset(self):
        self.env['ELF_HEADER'] = '7f454c460101'
        release = self.release('v1.2.3', arch='armv5', lite=True)
        self.assert_panel_access(self.install('--lite'))
        self.assertEqual(self.binary.read_bytes(), release.read_bytes())
        self.assertIn('/v1.2.3/keenproxy-lite-linux-armv5', self.requests.read_text())

    def test_expected_release_requires_managed_version_metadata(self):
        result = self.install('--version', 'v1.2.4', '--expect-current', 'v1.2.3')
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.requests.exists())
        self.assertFalse(self.binary.exists())
        self.assertFalse(self.release_record.exists())

    def test_missing_assets_and_unknown_cpu_leave_existing_files(self):
        first = self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        self.assertNotEqual(self.install('--version', 'v1.2.4').returncode, 0)
        self.env['CPU'] = 'riscv64'
        self.assertNotEqual(self.install().returncode, 0)
        self.assertEqual(self.binary.read_bytes(), first.read_bytes())
        self.assertTrue((self.prefix / 'running').exists())

    def test_unmanaged_process_is_left_alone(self):
        self.release('v1.2.3')
        self.executable(self.binary, 'echo old')
        self.command('pidof', 'echo 1234')
        result = self.install()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('unmanaged', result.stderr)
        self.assertIn('echo old', self.binary.read_text())
        self.assertFalse(self.config.exists())

    def test_dry_run_does_not_print_credentials(self):
        self.release('v1.2.3', dry_run='echo synthetic-password >&2; exit 1')
        result = self.install()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('failed validation', result.stderr)
        self.assertNotIn('synthetic-password', result.stdout + result.stderr)

    def test_successful_dry_run_does_not_print_credentials(self):
        self.release('v1.2.3', dry_run='echo synthetic-password; echo "# jumps"; exit 0')
        result = self.install()
        self.assert_panel_access(result)
        self.assertNotIn('synthetic-password', result.stdout + result.stderr)

    def test_upgrade_refuses_to_replace_files_during_service_action(self):
        first = self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        self.release('v1.2.4')
        lock = self.prefix / 'var/run/keenproxy/action.lock'
        lock.mkdir(parents=True)
        result = self.install('--version', 'v1.2.4')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('service action already in progress', result.stderr)
        self.assertEqual(self.binary.read_bytes(), first.read_bytes())
        self.assertTrue((self.prefix / 'running').exists())
        self.assertTrue(lock.is_dir())


class SpacedPrefixBootstrapTest(BootstrapFixture):
    prefix_name = 'opt dir'

    def test_access_command_quotes_paths_with_spaces(self):
        self.release('v1.2.3')
        result = self.install()
        self.assert_panel_access(result)
        self.assertIn(' ', str(self.prefix))
        self.assertIn(f"'{self.prefix}/bin/keenproxy'", result.stdout)
        self.assertIn(f"'{self.config}'", result.stdout)
        self.assert_url_queries(1)

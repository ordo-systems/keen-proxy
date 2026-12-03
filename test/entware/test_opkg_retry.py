"""Exercise the Entware provisioning opkg retry policy with a scripted opkg."""

import os
import pathlib
import subprocess
import tempfile
import textwrap
import unittest

SCRIPT = pathlib.Path(__file__).with_name('opkg-retry.sh')

DOWNLOAD_FAILURE = textwrap.dedent('''\
    Collected errors:
     * opkg_download: Failed to download https://feed.invalid/zoneinfo-europe_2026e-1_x64-3.2.ipk, wget returned 8.
     * opkg_install_pkg: Failed to download zoneinfo-europe. Perhaps you need to run 'opkg update'?
     * opkg_install_cmd: Cannot install package entware-opt.
''')
INDEX_FAILURE = textwrap.dedent('''\
    Collected errors:
     * opkg_download: Failed to download https://feed.invalid/Packages.gz, wget returned 4.
     * opkg_download: Check your network settings and connectivity.

''')
POSTINST_FAILURE = textwrap.dedent('''\
     * pkg_run_script: package "entware-opt" postinst script returned status 1.
     * opkg_configure: entware-opt.postinst returned 1.
''')
UNKNOWN_PACKAGE = textwrap.dedent('''\
    Collected errors:
     * opkg_install_cmd: Cannot install package missing.
''')
# opkg reports a package absent from the index at NOTICE level, on stdout.
MISSING_PACKAGE_NOTICE = "Unknown package 'iptables'.\n"
DOWNLOAD_AND_MISSING_PACKAGE = DOWNLOAD_FAILURE + " * opkg_install_cmd: Cannot install package iptables.\n"
# GNU Wget status 3 is a local file I/O error, not a network failure.
LOCAL_WGET_FAILURE = textwrap.dedent('''\
    Collected errors:
     * opkg_download: Failed to download https://feed.invalid/zoneinfo-europe_2026e-1_x64-3.2.ipk, wget returned 3.
     * opkg_install_pkg: Failed to download zoneinfo-europe. Perhaps you need to run 'opkg update'?
     * opkg_install_cmd: Cannot install package entware-opt.
''')

# Each attempt reads its exit status, stdout and stderr from attempt-N files.
FAKE_OPKG = textwrap.dedent('''\
    #!/bin/sh
    n=$(($(cat "$FAKE_DIR/count" 2>/dev/null || echo 0) + 1))
    echo "$n" >"$FAKE_DIR/count"
    echo "opkg attempt $n: $*"
    cat "$FAKE_DIR/attempt-$n.out" 2>/dev/null || :
    cat "$FAKE_DIR/attempt-$n.err" >&2 2>/dev/null || :
    exit "$(cat "$FAKE_DIR/attempt-$n.status" 2>/dev/null || echo 0)"
''')


class OpkgRetryTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = pathlib.Path(tmp.name)
        opkg = self.dir / 'opkg'
        opkg.write_text(FAKE_OPKG)
        opkg.chmod(0o755)

    def attempt(self, number: int, status: int, stderr: str = '', stdout: str = '') -> None:
        (self.dir / f'attempt-{number}.status').write_text(f'{status}\n')
        (self.dir / f'attempt-{number}.err').write_text(stderr)
        (self.dir / f'attempt-{number}.out').write_text(stdout)

    def assert_fatal_at_once(self, result: subprocess.CompletedProcess, status: int) -> None:
        self.assertEqual(result.returncode, status)
        self.assertEqual(self.attempts(), 1)
        self.assertEqual(self.sleeps(), [])
        self.assertNotIn('SCENARIO-STARTED', result.stdout)

    def provision(self, *args: str) -> subprocess.CompletedProcess:
        # Mirror topology.sh: set -eu, then the scenario only after opkg succeeds.
        driver = textwrap.dedent('''\
            set -eu
            . "$1"
            shift
            sleep() { echo "sleep $1" >>"$FAKE_DIR/sleeps"; }
            opkg_fetch "$@"
            echo SCENARIO-STARTED
        ''')
        env = dict(os.environ, OPKG=str(self.dir / 'opkg'), KP_OPKG_TMP=str(self.dir), FAKE_DIR=str(self.dir))
        return subprocess.run(['sh', '-c', driver, 'sh', str(SCRIPT), *args],
                              env=env, capture_output=True, text=True, timeout=30)

    def attempts(self) -> int:
        return int((self.dir / 'count').read_text())

    def sleeps(self) -> list[str]:
        path = self.dir / 'sleeps'
        return path.read_text().split()[1::2] if path.exists() else []

    def test_reruns_failed_downloads_until_success(self) -> None:
        self.attempt(1, 255, DOWNLOAD_FAILURE)
        self.attempt(2, 255, INDEX_FAILURE)
        self.attempt(3, 0)
        result = self.provision('install', 'entware-opt', 'iptables')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.attempts(), 3)
        self.assertEqual(self.sleeps(), ['15', '30'])
        self.assertIn('SCENARIO-STARTED', result.stdout)

    def test_download_and_postinst_failure_is_fatal_at_once(self) -> None:
        self.attempt(1, 255, DOWNLOAD_FAILURE + POSTINST_FAILURE)
        self.attempt(2, 0)
        result = self.provision('install', 'entware-opt', 'iptables')
        self.assertEqual(result.returncode, 255)
        self.assertEqual(self.attempts(), 1)
        self.assertEqual(self.sleeps(), [])
        self.assertNotIn('SCENARIO-STARTED', result.stdout)
        self.assertIn('postinst script returned status 1', result.stderr)

    def test_download_and_postinst_failure_with_binary_stderr_is_fatal_at_once(self) -> None:
        # A NUL byte makes GNU grep treat stderr as binary data.
        binary = 'postinst: \0corrupt diagnostic\n'
        self.attempt(1, 255, binary + DOWNLOAD_FAILURE + POSTINST_FAILURE)
        self.attempt(2, 0)
        result = self.provision('install', 'entware-opt', 'iptables')
        self.assert_fatal_at_once(result, 255)

    def test_download_with_unrecognized_stderr_is_fatal_at_once(self) -> None:
        self.attempt(1, 1, DOWNLOAD_FAILURE + 'postinst: cannot create /opt/etc/profile\n')
        result = self.provision('install', 'entware-opt')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.attempts(), 1)
        self.assertNotIn('SCENARIO-STARTED', result.stdout)

    def test_non_download_failure_is_fatal_at_once(self) -> None:
        self.attempt(1, 255, UNKNOWN_PACKAGE)
        result = self.provision('install', 'missing')
        self.assertEqual(result.returncode, 255)
        self.assertEqual(self.attempts(), 1)
        self.assertNotIn('SCENARIO-STARTED', result.stdout)

    def test_download_failure_with_missing_package_is_fatal_at_once(self) -> None:
        self.attempt(1, 255, DOWNLOAD_AND_MISSING_PACKAGE, MISSING_PACKAGE_NOTICE)
        self.attempt(2, 0)
        result = self.provision('install', 'entware-opt', 'iptables')
        self.assert_fatal_at_once(result, 255)
        self.assertIn("Unknown package 'iptables'.", result.stdout)

    def test_local_wget_failure_is_fatal_at_once(self) -> None:
        self.attempt(1, 255, LOCAL_WGET_FAILURE)
        self.attempt(2, 0)
        result = self.provision('install', 'entware-opt')
        self.assert_fatal_at_once(result, 255)

    def test_persistent_download_failure_stops_after_four_attempts(self) -> None:
        for number in range(1, 6):
            self.attempt(number, 255, INDEX_FAILURE)
        result = self.provision('update')
        self.assertEqual(result.returncode, 255)
        self.assertEqual(self.attempts(), 4)
        self.assertEqual(self.sleeps(), ['15', '30', '45'])
        self.assertNotIn('SCENARIO-STARTED', result.stdout)


if __name__ == '__main__':
    unittest.main()

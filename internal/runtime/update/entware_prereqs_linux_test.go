//go:build linux

package update

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func writePrereqFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0755))
	require.NoError(t, os.WriteFile(path, []byte(content), mode))
}

func newEntwarePrereqManagerWithLog(t *testing.T, platform, arch string, log *slog.Logger) (*Manager, string) {
	t.Helper()
	root := t.TempDir()
	prefix := filepath.Join(root, "opt")
	dir := filepath.Join(prefix, "var/lib/keenproxy/updates")
	meta := filepath.Join(prefix, "share/keenproxy/release")
	writePrereqFile(t, meta, "current v0.5.0\nvariant full\n", 0600)
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	m := NewAt(meta, dir, prefix, "/bin/sh", arch, platform, log)
	require.NotNil(t, m, "NewAt returned nil")
	return m, prefix
}

func newEntwarePrereqManager(t *testing.T, platform, arch string) (*Manager, string) {
	t.Helper()
	return newEntwarePrereqManagerWithLog(t, platform, arch, nil)
}

func writeCleanOpkgConf(t *testing.T, prefix string) {
	t.Helper()
	writePrereqFile(t, filepath.Join(prefix, "etc/opkg.conf"), "src/gz entware http://bin.entware.net/aarch64-k3.10\ndest root /\n", 0644)
}

func TestEntwarePrereqsNonApplicable(t *testing.T) {
	ctx := context.Background()

	var nilMgr *Manager
	got := nilMgr.EntwarePrereqs(ctx)
	require.False(t, got.Applicable, "nil manager: unexpected status %+v", got)
	require.False(t, got.Ready, "nil manager: unexpected status %+v", got)
	require.False(t, got.CanInstall, "nil manager: unexpected status %+v", got)
	require.False(t, got.OpkgAvailable, "nil manager: unexpected status %+v", got)
	require.False(t, got.ConfigUnreadable, "nil manager: unexpected status %+v", got)
	require.NotNil(t, got.Packages, "nil manager: unexpected status %+v", got)
	require.Empty(t, got.Packages, "nil manager: unexpected status %+v", got)
	require.NotNil(t, got.ConfigIssues, "nil manager: unexpected status %+v", got)
	require.Empty(t, got.ConfigIssues, "nil manager: unexpected status %+v", got)
	_, err := nilMgr.InstallEntwarePrereqs(ctx)
	require.ErrorIs(t, err, ErrEntwarePrereqsUnavailable, "nil manager install")

	for _, tc := range []struct {
		name, platform, arch string
	}{
		{name: "openwrt", platform: "openwrt", arch: "arm64"},
		{name: "entware 386", platform: "entware", arch: "386"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, _ := newEntwarePrereqManager(t, tc.platform, tc.arch)
			status := m.EntwarePrereqs(ctx)
			require.False(t, status.Applicable, "unexpected status: %+v", status)
			require.NotNil(t, status.Packages, "unexpected status: %+v", status)
			require.Empty(t, status.Packages, "unexpected status: %+v", status)
			require.NotNil(t, status.ConfigIssues, "unexpected status: %+v", status)
			require.Empty(t, status.ConfigIssues, "unexpected status: %+v", status)
			_, err := m.InstallEntwarePrereqs(ctx)
			require.ErrorIs(t, err, ErrEntwarePrereqsUnavailable, "install")
		})
	}
}

func TestEntwarePrereqsProbeStates(t *testing.T) {
	ctx := context.Background()
	m, prefix := newEntwarePrereqManager(t, "entware", "arm64")

	// Nothing installed, no opkg, missing opkg.conf.
	status := m.EntwarePrereqs(ctx)
	require.True(t, status.Applicable, "empty prefix: unexpected status %+v", status)
	require.False(t, status.Ready, "empty prefix: unexpected status %+v", status)
	require.False(t, status.CanInstall, "empty prefix: unexpected status %+v", status)
	require.False(t, status.OpkgAvailable, "empty prefix: unexpected status %+v", status)
	require.True(t, status.ConfigUnreadable, "empty prefix: unexpected status %+v", status)
	wantNames := []string{"openssl-util", "wget-ssl", "ca-bundle", "curl", "flock"}
	require.Len(t, status.Packages, len(wantNames), "packages: %+v", status.Packages)
	for i, name := range wantNames {
		require.Equal(t, name, status.Packages[i].Name, "package %d: %+v", i, status.Packages[i])
		require.False(t, status.Packages[i].Installed, "package %d: %+v", i, status.Packages[i])
	}

	// Add opkg, clean opkg.conf, wget-nossl (no +https), symlink ca-bundle, non-executable curl and flock.
	writeCleanOpkgConf(t, prefix)
	writePrereqFile(t, filepath.Join(prefix, "bin/opkg"), "#!/bin/sh\nexit 0\n", 0755)
	writePrereqFile(t, filepath.Join(prefix, "bin/wget"), "#!/bin/sh\necho 'GNU Wget 1.21 built on linux-gnu.'\necho '-https +ipv6'\n", 0755)
	realCA := filepath.Join(prefix, "etc/ssl/certs/real.crt")
	writePrereqFile(t, realCA, "-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n", 0644)
	require.NoError(t, os.Symlink(realCA, filepath.Join(prefix, "etc/ssl/certs/ca-certificates.crt")))
	writePrereqFile(t, filepath.Join(prefix, "bin/curl"), "#!/bin/sh\n", 0644)
	writePrereqFile(t, filepath.Join(prefix, "bin/flock"), "#!/bin/sh\n", 0644)

	status = m.EntwarePrereqs(ctx)
	require.True(t, status.OpkgAvailable, "partial prefix: unexpected status %+v", status)
	require.False(t, status.ConfigUnreadable, "partial prefix: unexpected status %+v", status)
	require.False(t, status.Ready, "partial prefix: unexpected status %+v", status)
	require.True(t, status.CanInstall, "partial prefix: unexpected status %+v", status)
	for _, pkg := range status.Packages {
		require.False(t, pkg.Installed, "expected %s to be rejected, got installed: %+v", pkg.Name, status.Packages)
	}

	// Replace with valid openssl, wget-ssl (+https), regular non-empty ca-bundle, executable curl and flock.
	writePrereqFile(t, filepath.Join(prefix, "bin/openssl"), "#!/bin/sh\nexit 0\n", 0755)
	writePrereqFile(t, filepath.Join(prefix, "bin/wget"), "#!/bin/sh\necho 'GNU Wget 1.21 built on linux-gnu.'\necho '+digest +https +ipv6'\n", 0755)
	require.NoError(t, os.Remove(filepath.Join(prefix, "etc/ssl/certs/ca-certificates.crt")))
	writePrereqFile(t, filepath.Join(prefix, "etc/ssl/certs/ca-certificates.crt"), "-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n", 0644)
	require.NoError(t, os.Chmod(filepath.Join(prefix, "bin/curl"), 0755))
	require.NoError(t, os.Chmod(filepath.Join(prefix, "bin/flock"), 0755))

	status = m.EntwarePrereqs(ctx)
	require.True(t, status.Applicable, "ready prefix: unexpected status %+v", status)
	require.True(t, status.OpkgAvailable, "ready prefix: unexpected status %+v", status)
	require.False(t, status.ConfigUnreadable, "ready prefix: unexpected status %+v", status)
	require.True(t, status.Ready, "ready prefix: unexpected status %+v", status)
	require.False(t, status.CanInstall, "ready prefix: unexpected status %+v", status)
	for _, pkg := range status.Packages {
		require.True(t, pkg.Installed, "expected %s installed, got %+v", pkg.Name, status.Packages)
	}
}

func TestEntwarePrereqsConfigIssuesAndUnreadable(t *testing.T) {
	ctx := context.Background()

	t.Run("forbidden options detected", func(t *testing.T) {
		m, prefix := newEntwarePrereqManager(t, "entware", "arm64")
		writePrereqFile(t, filepath.Join(prefix, "bin/opkg"), "#!/bin/sh\nexit 0\n", 0755)

		writePrereqFile(t, filepath.Join(prefix, "etc/opkg.conf"), strings.Join([]string{
			"# option offline_root /tmp/ignored",
			"  # option force_checksum",
			"option no_check_certificate 1",
			"option force_checksum",
			"",
		}, "\n"), 0644)
		writePrereqFile(t, filepath.Join(prefix, "etc/opkg/custom.conf"), strings.Join([]string{
			"option force_checksum",
			"option offline_root /mnt/other",
		}, "\n"), 0644)

		status := m.EntwarePrereqs(ctx)
		want := []string{"force_checksum", "no_check_certificate", "offline_root"}
		require.Equal(t, want, status.ConfigIssues)
		require.False(t, status.ConfigUnreadable, "config issues must block ready and can_install: %+v", status)
		require.False(t, status.Ready, "config issues must block ready and can_install: %+v", status)
		require.False(t, status.CanInstall, "config issues must block ready and can_install: %+v", status)
		_, err := m.InstallEntwarePrereqs(ctx)
		require.ErrorIs(t, err, ErrEntwarePrereqsUnavailable, "install with config issues")
	})

	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, prefix string)
	}{
		{
			name:  "missing opkg.conf",
			setup: func(t *testing.T, prefix string) {},
		},
		{
			name: "symlink opkg.conf",
			setup: func(t *testing.T, prefix string) {
				target := filepath.Join(prefix, "tmp/real-opkg.conf")
				writePrereqFile(t, target, "dest root /\n", 0644)
				require.NoError(t, os.MkdirAll(filepath.Join(prefix, "etc"), 0755))
				require.NoError(t, os.Symlink(target, filepath.Join(prefix, "etc/opkg.conf")))
			},
		},
		{
			name: "oversized opkg.conf",
			setup: func(t *testing.T, prefix string) {
				writePrereqFile(t, filepath.Join(prefix, "etc/opkg.conf"), strings.Repeat("#a\n", opkgMaxConfigBytes/2), 0644)
			},
		},
		{
			name: "symlink etc/opkg directory",
			setup: func(t *testing.T, prefix string) {
				writeCleanOpkgConf(t, prefix)
				targetDir := filepath.Join(prefix, "tmp/opkg-dir")
				require.NoError(t, os.MkdirAll(targetDir, 0755))
				require.NoError(t, os.Symlink(targetDir, filepath.Join(prefix, "etc/opkg")))
			},
		},
		{
			name: "symlink etc/opkg/*.conf",
			setup: func(t *testing.T, prefix string) {
				writeCleanOpkgConf(t, prefix)
				target := filepath.Join(prefix, "tmp/evil.conf")
				writePrereqFile(t, target, "dest root /\n", 0644)
				require.NoError(t, os.MkdirAll(filepath.Join(prefix, "etc/opkg"), 0755))
				require.NoError(t, os.Symlink(target, filepath.Join(prefix, "etc/opkg/symlink.conf")))
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, prefix := newEntwarePrereqManager(t, "entware", "arm64")
			writePrereqFile(t, filepath.Join(prefix, "bin/opkg"), "#!/bin/sh\nexit 0\n", 0755)
			writePrereqFile(t, filepath.Join(prefix, "bin/openssl"), "#!/bin/sh\nexit 0\n", 0755)
			writePrereqFile(t, filepath.Join(prefix, "bin/wget"), "#!/bin/sh\necho '+https'\n", 0755)
			writePrereqFile(t, filepath.Join(prefix, "etc/ssl/certs/ca-certificates.crt"), "CERT\n", 0644)
			tc.setup(t, prefix)

			status := m.EntwarePrereqs(ctx)
			require.True(t, status.ConfigUnreadable, "expected ConfigUnreadable=true, Ready=false, CanInstall=false; got %+v", status)
			require.False(t, status.Ready, "expected ConfigUnreadable=true, Ready=false, CanInstall=false; got %+v", status)
			require.False(t, status.CanInstall, "expected ConfigUnreadable=true, Ready=false, CanInstall=false; got %+v", status)
			_, err := m.InstallEntwarePrereqs(ctx)
			require.ErrorIs(t, err, ErrEntwarePrereqsUnavailable, "install with unreadable config")
		})
	}
}

func TestEntwarePrereqsInstallBusyAndIdempotent(t *testing.T) {
	ctx := context.Background()

	t.Run("exclusive lock returns ErrBusy", func(t *testing.T) {
		m, prefix := newEntwarePrereqManager(t, "entware", "arm64")
		writeCleanOpkgConf(t, prefix)
		writePrereqFile(t, filepath.Join(prefix, "bin/opkg"), "#!/bin/sh\nexit 0\n", 0755)
		lock, err := m.lock(unix.LOCK_EX)
		require.NoError(t, err)
		defer lock.Close()

		_, err = m.InstallEntwarePrereqs(ctx)
		require.ErrorIs(t, err, ErrBusy, "locked install")
	})

	t.Run("pending transaction returns ErrBusy", func(t *testing.T) {
		m, prefix := newEntwarePrereqManager(t, "entware", "arm64")
		writeCleanOpkgConf(t, prefix)
		writePrereqFile(t, filepath.Join(prefix, "bin/opkg"), "#!/bin/sh\nexit 0\n", 0755)
		writePrereqFile(t, filepath.Join(filepath.Dir(m.metadata), "package-install-in-progress"), "pending\n", 0600)

		_, err := m.InstallEntwarePrereqs(ctx)
		require.ErrorIs(t, err, ErrBusy, "pending transaction install")
	})

	t.Run("idempotent no-op when all packages installed", func(t *testing.T) {
		m, prefix := newEntwarePrereqManager(t, "entware", "arm64")
		writeCleanOpkgConf(t, prefix)
		calledMarker := filepath.Join(prefix, "opkg-called")
		writePrereqFile(t, filepath.Join(prefix, "bin/opkg"), "#!/bin/sh\necho called > "+calledMarker+"\nexit 1\n", 0755)
		writePrereqFile(t, filepath.Join(prefix, "bin/openssl"), "#!/bin/sh\nexit 0\n", 0755)
		writePrereqFile(t, filepath.Join(prefix, "bin/wget"), "#!/bin/sh\necho '+https'\n", 0755)
		writePrereqFile(t, filepath.Join(prefix, "etc/ssl/certs/ca-certificates.crt"), "CERT\n", 0644)
		writePrereqFile(t, filepath.Join(prefix, "bin/curl"), "#!/bin/sh\nexit 0\n", 0755)
		writePrereqFile(t, filepath.Join(prefix, "bin/flock"), "#!/bin/sh\nexit 0\n", 0755)

		status, err := m.InstallEntwarePrereqs(ctx)
		require.NoError(t, err, "idempotent install returned error")
		require.True(t, status.Ready, "unexpected status: %+v", status)
		require.False(t, status.CanInstall, "unexpected status: %+v", status)
		_, err = os.Stat(calledMarker)
		require.ErrorIs(t, err, os.ErrNotExist, "opkg should not have been called when all prerequisites are present")
	})
}

func TestEntwarePrereqsInstallMissingOnlyAndCleanEnv(t *testing.T) {
	ctx := context.Background()
	t.Setenv("OPKG_CONF_DIR", "/tmp/poison-opkg-conf")
	t.Setenv("OFFLINE_ROOT", "/tmp/poison-offline-root")

	m, prefix := newEntwarePrereqManager(t, "entware", "arm64")
	writeCleanOpkgConf(t, prefix)
	// Pre-install curl, ca-bundle, and flock; leave openssl-util and wget-ssl missing.
	writePrereqFile(t, filepath.Join(prefix, "bin/curl"), "#!/bin/sh\nexit 0\n", 0755)
	writePrereqFile(t, filepath.Join(prefix, "etc/ssl/certs/ca-certificates.crt"), "CERT\n", 0644)
	writePrereqFile(t, filepath.Join(prefix, "bin/flock"), "#!/bin/sh\nexit 0\n", 0755)

	logFile := filepath.Join(prefix, "opkg.log")
	envFile := filepath.Join(prefix, "opkg.env")
	script := `#!/bin/sh
printf '%s\n' "$*" >> "` + logFile + `"
env > "` + envFile + `"
if [ "$1" = "install" ]; then
  shift
  for pkg in "$@"; do
    case "$pkg" in
      openssl-util)
        printf '#!/bin/sh\nexit 0\n' > "` + filepath.Join(prefix, "bin/openssl") + `"
        chmod 755 "` + filepath.Join(prefix, "bin/openssl") + `"
        ;;
      wget-ssl)
        printf '#!/bin/sh\necho +https\n' > "` + filepath.Join(prefix, "bin/wget") + `"
        chmod 755 "` + filepath.Join(prefix, "bin/wget") + `"
        ;;
    esac
  done
fi
exit 0
`
	writePrereqFile(t, filepath.Join(prefix, "bin/opkg"), script, 0755)

	status, err := m.InstallEntwarePrereqs(ctx)
	require.NoError(t, err, "install failed")
	require.True(t, status.Ready, "expected ready after install, got %+v", status)
	require.False(t, status.CanInstall, "expected ready after install, got %+v", status)

	rawLog, err := os.ReadFile(logFile)
	require.NoError(t, err)
	gotLines := strings.Split(strings.TrimSpace(string(rawLog)), "\n")
	wantLines := []string{"update", "install openssl-util wget-ssl"}
	require.Equal(t, wantLines, gotLines, "opkg invocations")

	rawEnv, err := os.ReadFile(envFile)
	require.NoError(t, err)
	envText := string(rawEnv)
	require.NotContains(t, envText, "OPKG_CONF_DIR=", "poisoned env leaked into opkg")
	require.NotContains(t, envText, "OFFLINE_ROOT=", "poisoned env leaked into opkg")
	wantPathPrefix := "PATH=" + filepath.Join(prefix, "bin") + ":" + filepath.Join(prefix, "sbin") + ":"
	require.Contains(t, envText, wantPathPrefix, "unexpected opkg env")
	require.Contains(t, envText, "LC_ALL=C", "unexpected opkg env")
}

func TestEntwarePrereqsOpkgUpdateSignatureFailureAfterNoise(t *testing.T) {
	ctx := context.Background()
	m, prefix := newEntwarePrereqManager(t, "entware", "arm64")
	writeCleanOpkgConf(t, prefix)

	installCalled := filepath.Join(prefix, "install-called")
	// Emit >32 KiB of leading noise followed by a signature failure diagnostic, and exit 0.
	script := `#!/bin/sh
if [ "$1" = "install" ]; then
  echo called > "` + installCalled + `"
  exit 0
fi
i=0
while [ "$i" -lt 400 ]; do
  printf 'Downloading http://bin.entware.net/aarch64-k3.10/Packages.gz line %04d padding-padding-padding-padding\n' "$i"
  i=$((i + 1))
done
echo 'Signature check failed.' >&2
exit 0
`
	writePrereqFile(t, filepath.Join(prefix, "bin/opkg"), script, 0755)

	_, err := m.InstallEntwarePrereqs(ctx)
	require.EqualError(t, err, "opkg update reported a signature verification failure")
	_, statErr := os.Stat(installCalled)
	require.ErrorIs(t, statErr, os.ErrNotExist, "opkg install must not run after opkg update signature failure")
}

func TestEntwarePrereqsInstallOpkgFailureClassifiedWithoutLeakingOutput(t *testing.T) {
	ctx := context.Background()

	t.Run("private feed credentials never leak to error or slog", func(t *testing.T) {
		var logBuf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logBuf, nil))
		m, prefix := newEntwarePrereqManagerWithLog(t, "entware", "arm64", logger)
		writeCleanOpkgConf(t, prefix)
		writePrereqFile(t, filepath.Join(prefix, "bin/opkg"), "#!/bin/sh\necho 'Downloading https://user:TOP_SECRET_TOKEN@private-feed.example/Packages.gz' >&2\nexit 1\n", 0755)

		status, err := m.InstallEntwarePrereqs(ctx)
		require.EqualError(t, err, "opkg update failed (exit 1)")
		require.False(t, status.Ready, "status must not be ready: %+v", status)
		combined := err.Error() + "\n" + logBuf.String()
		require.NotContains(t, combined, "TOP_SECRET_TOKEN", "private feed details leaked")
		require.NotContains(t, combined, "private-feed.example", "private feed details leaked")
	})

	t.Run("opkg lock conflict classified", func(t *testing.T) {
		m, prefix := newEntwarePrereqManager(t, "entware", "arm64")
		writeCleanOpkgConf(t, prefix)
		writePrereqFile(t, filepath.Join(prefix, "bin/opkg"), "#!/bin/sh\necho 'Collected errors:\n * opkg_lock: Could not lock /opt/var/lock/opkg.lock: Resource temporarily unavailable.' >&2\nexit 255\n", 0755)

		_, err := m.InstallEntwarePrereqs(ctx)
		require.EqualError(t, err, "opkg is locked by another process")
	})

	t.Run("opkg install exit code classified", func(t *testing.T) {
		m, prefix := newEntwarePrereqManager(t, "entware", "arm64")
		writeCleanOpkgConf(t, prefix)
		writePrereqFile(t, filepath.Join(prefix, "bin/opkg"), "#!/bin/sh\nif [ \"$1\" = \"update\" ]; then exit 0; fi\necho 'Cannot install https://user:TOP_SECRET_TOKEN@private-feed.example/pkg.ipk' >&2\nexit 2\n", 0755)

		_, err := m.InstallEntwarePrereqs(ctx)
		require.EqualError(t, err, "opkg install failed (exit 2)")
	})
}

func TestEntwarePrereqsInstallTimeoutKillsProcessGroupAndReleasesLock(t *testing.T) {
	m, prefix := newEntwarePrereqManager(t, "entware", "arm64")
	writeCleanOpkgConf(t, prefix)

	// Spawn a background child inheriting stdout/stderr, then wait.
	script := `#!/bin/sh
sleep 30 &
wait
`
	writePrereqFile(t, filepath.Join(prefix, "bin/opkg"), script, 0755)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := m.InstallEntwarePrereqs(ctx)
	elapsed := time.Since(start)
	require.EqualError(t, err, "opkg update timed out")
	require.LessOrEqual(t, elapsed, 3*time.Second, "timeout did not promptly terminate process group")

	// Exclusive job lock must be released immediately after timeout.
	lock, lockErr := m.lock(unix.LOCK_EX)
	require.NoError(t, lockErr, "job.lock remained held after timeout")
	_ = lock.Close()
}

func withOpkgTimeouts(t *testing.T, updateTimeout, installTimeout, termGrace time.Duration) {
	t.Helper()
	prevUpdate, prevInstall, prevGrace := opkgUpdateTimeout, opkgInstallTimeout, opkgTermGrace
	opkgUpdateTimeout = updateTimeout
	opkgInstallTimeout = installTimeout
	opkgTermGrace = termGrace
	t.Cleanup(func() {
		opkgUpdateTimeout = prevUpdate
		opkgInstallTimeout = prevInstall
		opkgTermGrace = prevGrace
	})
}

func assertProcNotLive(t *testing.T, pidFile string) {
	t.Helper()
	rawPID, err := os.ReadFile(pidFile)
	require.NoError(t, err, "read child pid file %s", pidFile)
	pid := strings.TrimSpace(string(rawPID))
	require.True(t, isASCIIUnsigned(pid), "invalid child pid %q", pid)
	stat, err := os.ReadFile("/proc/" + pid + "/stat")
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	require.NoError(t, err, "read /proc/%s/stat", pid)
	idx := bytes.LastIndexByte(stat, ')')
	if idx >= 0 && idx+1 < len(stat) {
		fields := strings.Fields(string(stat[idx+1:]))
		if len(fields) >= 1 && (fields[0] == "Z" || fields[0] == "X") {
			return
		}
	}
	require.FailNowf(t, "child remained live", "child pid %s remained live after timeout cleanup: %s", pid, strings.TrimSpace(string(stat)))
}

func TestStatLineLiveInPGRP(t *testing.T) {
	for _, tc := range []struct {
		name string
		line string
		pgrp string
		want bool
	}{
		{name: "live member with spaces and parens in comm", line: "42 (wget (ssl) helper) S 1 100 100 0\n", pgrp: "100", want: true},
		{name: "zombie member ignored", line: "100 (opkg) Z 1 100 100 0\n", pgrp: "100", want: false},
		{name: "dead member ignored", line: "42 (sleep) X 1 100 100 0\n", pgrp: "100", want: false},
		{name: "different pgrp ignored", line: "42 (sleep) S 1 200 200 0\n", pgrp: "100", want: false},
		{name: "malformed line ignored", line: "42 no-parens S 1 100\n", pgrp: "100", want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, statLineLiveInPGRP([]byte(tc.line), tc.pgrp), "statLineLiveInPGRP(%q, %q)", tc.line, tc.pgrp)
		})
	}
}

func TestEntwarePrereqsInstallSeparateTimeoutBudgets(t *testing.T) {
	t.Run("install gets its own larger budget independent of update duration", func(t *testing.T) {
		withOpkgTimeouts(t, 1400*time.Millisecond, 3500*time.Millisecond, 200*time.Millisecond)
		m, prefix := newEntwarePrereqManager(t, "entware", "arm64")
		writeCleanOpkgConf(t, prefix)
		writePrereqFile(t, filepath.Join(prefix, "bin/curl"), "#!/bin/sh\nexit 0\n", 0755)
		writePrereqFile(t, filepath.Join(prefix, "bin/wget"), "#!/bin/sh\necho +https\n", 0755)
		writePrereqFile(t, filepath.Join(prefix, "etc/ssl/certs/ca-certificates.crt"), "CERT\n", 0644)
		writePrereqFile(t, filepath.Join(prefix, "bin/flock"), "#!/bin/sh\nexit 0\n", 0755)

		// Update sleeps 1s (< 1.4s) and install sleeps 2s (> 1.4s update timeout,
		// < 3.5s install timeout), proving install receives both a fresh and
		// strictly larger timeout budget.
		script := `#!/bin/sh
if [ "$1" = "update" ]; then
  sleep 1
  exit 0
fi
if [ "$1" = "install" ]; then
  sleep 2
  printf '#!/bin/sh\nexit 0\n' > "` + filepath.Join(prefix, "bin/openssl") + `"
  chmod 755 "` + filepath.Join(prefix, "bin/openssl") + `"
  exit 0
fi
exit 1
`
		writePrereqFile(t, filepath.Join(prefix, "bin/opkg"), script, 0755)

		status, err := m.InstallEntwarePrereqs(context.Background())
		require.NoError(t, err, "install failed despite independent larger budget")
		require.True(t, status.Ready, "expected ready after install, got %+v", status)
		require.False(t, status.CanInstall, "expected ready after install, got %+v", status)
	})

	t.Run("install timeout is classified and releases lock", func(t *testing.T) {
		withOpkgTimeouts(t, 2*time.Second, 250*time.Millisecond, 200*time.Millisecond)
		m, prefix := newEntwarePrereqManager(t, "entware", "arm64")
		writeCleanOpkgConf(t, prefix)

		script := `#!/bin/sh
if [ "$1" = "update" ]; then
  exit 0
fi
sleep 30 &
wait
`
		writePrereqFile(t, filepath.Join(prefix, "bin/opkg"), script, 0755)

		start := time.Now()
		_, err := m.InstallEntwarePrereqs(context.Background())
		elapsed := time.Since(start)
		require.EqualError(t, err, "opkg install timed out")
		require.LessOrEqual(t, elapsed, 1200*time.Millisecond, "install timeout did not promptly terminate under install budget")
		lock, lockErr := m.lock(unix.LOCK_EX)
		require.NoError(t, lockErr, "job.lock remained held after install timeout")
		_ = lock.Close()
	})
}

func TestEntwarePrereqsTimeoutSendsSIGTERMFirstAndEscalatesToSIGKILL(t *testing.T) {
	t.Run("SIGTERM delivered before SIGKILL allows graceful cleanup", func(t *testing.T) {
		withOpkgTimeouts(t, 300*time.Millisecond, 2*time.Second, 2*time.Second)
		m, prefix := newEntwarePrereqManager(t, "entware", "arm64")
		writeCleanOpkgConf(t, prefix)

		marker := filepath.Join(prefix, "term-received")
		script := `#!/bin/sh
trap 'printf term > "` + marker + `"; exit 0' TERM
sleep 30 &
wait
`
		writePrereqFile(t, filepath.Join(prefix, "bin/opkg"), script, 0755)

		start := time.Now()
		_, err := m.InstallEntwarePrereqs(context.Background())
		elapsed := time.Since(start)
		require.EqualError(t, err, "opkg update timed out")
		raw, readErr := os.ReadFile(marker)
		require.NoError(t, readErr, "expected SIGTERM trap to write marker before SIGKILL")
		require.Equal(t, "term", string(raw), "expected SIGTERM trap to write marker before SIGKILL")
		require.Less(t, elapsed, 1800*time.Millisecond, "expected graceful SIGTERM exit before grace expired")
		lock, lockErr := m.lock(unix.LOCK_EX)
		require.NoError(t, lockErr, "job.lock remained held after SIGTERM timeout")
		_ = lock.Close()
	})

	t.Run("stubborn process group ignoring SIGTERM is killed after grace", func(t *testing.T) {
		withOpkgTimeouts(t, 300*time.Millisecond, 2*time.Second, 250*time.Millisecond)
		m, prefix := newEntwarePrereqManager(t, "entware", "arm64")
		writeCleanOpkgConf(t, prefix)

		childPIDFile := filepath.Join(prefix, "stubborn-child.pid")
		script := `#!/bin/sh
trap '' TERM
(trap '' TERM; exec sleep 30) &
printf '%s\n' "$!" > "` + childPIDFile + `"
wait
`
		writePrereqFile(t, filepath.Join(prefix, "bin/opkg"), script, 0755)

		start := time.Now()
		_, err := m.InstallEntwarePrereqs(context.Background())
		elapsed := time.Since(start)
		require.EqualError(t, err, "opkg update timed out")
		require.GreaterOrEqual(t, elapsed, 500*time.Millisecond, "killed before timeout+grace elapsed")
		require.LessOrEqual(t, elapsed, 2500*time.Millisecond, "SIGKILL escalation did not promptly reap stubborn process group")
		assertProcNotLive(t, childPIDFile)
		lock, lockErr := m.lock(unix.LOCK_EX)
		require.NoError(t, lockErr, "job.lock remained held after SIGKILL escalation")
		_ = lock.Close()
	})

	t.Run("cooperative leader exiting on SIGTERM still escalates SIGKILL to detached child", func(t *testing.T) {
		withOpkgTimeouts(t, 300*time.Millisecond, 2*time.Second, 250*time.Millisecond)
		m, prefix := newEntwarePrereqManager(t, "entware", "arm64")
		writeCleanOpkgConf(t, prefix)

		childPIDFile := filepath.Join(prefix, "detached-child.pid")
		// Leader exits cleanly on SIGTERM while a child ignores SIGTERM and
		// closes stdout/stderr; cleanup must not stop early and must kill the
		// child before returning and releasing job.lock.
		script := `#!/bin/sh
trap 'exit 0' TERM
(trap '' TERM; exec sleep 30 </dev/null >/dev/null 2>&1) &
printf '%s\n' "$!" > "` + childPIDFile + `"
sleep 30 &
wait
`
		writePrereqFile(t, filepath.Join(prefix, "bin/opkg"), script, 0755)

		start := time.Now()
		_, err := m.InstallEntwarePrereqs(context.Background())
		elapsed := time.Since(start)
		require.EqualError(t, err, "opkg update timed out")
		require.GreaterOrEqual(t, elapsed, 500*time.Millisecond, "returned before grace+SIGKILL for surviving detached child")
		require.LessOrEqual(t, elapsed, 2500*time.Millisecond, "SIGKILL escalation did not promptly kill detached child")
		assertProcNotLive(t, childPIDFile)
		lock, lockErr := m.lock(unix.LOCK_EX)
		require.NoError(t, lockErr, "job.lock remained held after detached child cleanup")
		_ = lock.Close()
	})

	t.Run("leader exiting before deadline still enforces timeout and SIGKILL on pipe-holding child", func(t *testing.T) {
		withOpkgTimeouts(t, 300*time.Millisecond, 2*time.Second, 250*time.Millisecond)
		m, prefix := newEntwarePrereqManager(t, "entware", "arm64")
		writeCleanOpkgConf(t, prefix)

		childPIDFile := filepath.Join(prefix, "pipe-child.pid")
		// Leader exits 0 immediately while a child ignores SIGTERM and holds
		// stdout/stderr open; the phase timeout must still fire, escalate to
		// SIGKILL, and kill the child before returning and releasing job.lock.
		script := `#!/bin/sh
(trap '' TERM; exec sleep 30) &
printf '%s\n' "$!" > "` + childPIDFile + `"
exit 0
`
		writePrereqFile(t, filepath.Join(prefix, "bin/opkg"), script, 0755)

		start := time.Now()
		_, err := m.InstallEntwarePrereqs(context.Background())
		elapsed := time.Since(start)
		require.EqualError(t, err, "opkg update timed out")
		require.GreaterOrEqual(t, elapsed, 500*time.Millisecond, "returned before phase timeout+grace elapsed")
		require.LessOrEqual(t, elapsed, 2500*time.Millisecond, "SIGKILL escalation did not promptly kill pipe-holding child")
		assertProcNotLive(t, childPIDFile)
		lock, lockErr := m.lock(unix.LOCK_EX)
		require.NoError(t, lockErr, "job.lock remained held after pipe-holding child cleanup")
		_ = lock.Close()
	})
}

func TestProbeFlock(t *testing.T) {
	ctx := context.Background()

	t.Run("standalone bin/flock", func(t *testing.T) {
		prefix := t.TempDir()
		writePrereqFile(t, filepath.Join(prefix, "bin/flock"), "#!/bin/sh\nexit 0\n", 0755)
		require.True(t, probeFlock(ctx, prefix))
	})

	t.Run("non-executable bin/flock without busybox", func(t *testing.T) {
		prefix := t.TempDir()
		writePrereqFile(t, filepath.Join(prefix, "bin/flock"), "#!/bin/sh\nexit 0\n", 0644)
		require.False(t, probeFlock(ctx, prefix))
	})

	t.Run("busybox --list includes flock", func(t *testing.T) {
		prefix := t.TempDir()
		writePrereqFile(t, filepath.Join(prefix, "bin/busybox"), "#!/bin/sh\nif [ \"$1\" = \"--list\" ]; then\n  printf 'sh\\nflock\\nwget\\n'\n  exit 0\nfi\nexit 1\n", 0755)
		require.True(t, probeFlock(ctx, prefix))
	})

	t.Run("busybox --list excludes flock", func(t *testing.T) {
		prefix := t.TempDir()
		writePrereqFile(t, filepath.Join(prefix, "bin/busybox"), "#!/bin/sh\nif [ \"$1\" = \"--list\" ]; then\n  printf 'sh\\nflockx\\nmyflock\\nwget\\n'\n  exit 0\nfi\nexit 1\n", 0755)
		require.False(t, probeFlock(ctx, prefix))
	})

	t.Run("missing both bin/flock and bin/busybox", func(t *testing.T) {
		prefix := t.TempDir()
		require.False(t, probeFlock(ctx, prefix))
	})

	t.Run("standalone sbin/flock", func(t *testing.T) {
		prefix := t.TempDir()
		writePrereqFile(t, filepath.Join(prefix, "sbin/flock"), "#!/bin/sh\nexit 0\n", 0755)
		require.True(t, probeFlock(ctx, prefix))
	})

	t.Run("sbin/busybox --list includes flock", func(t *testing.T) {
		prefix := t.TempDir()
		writePrereqFile(t, filepath.Join(prefix, "sbin/busybox"), "#!/bin/sh\nif [ \"$1\" = \"--list\" ]; then\n  printf 'sh\\nflock\\nwget\\n'\n  exit 0\nfi\nexit 1\n", 0755)
		require.True(t, probeFlock(ctx, prefix))
	})

	t.Run("first executable busybox in PATH order wins", func(t *testing.T) {
		prefix := t.TempDir()
		writePrereqFile(t, filepath.Join(prefix, "bin/busybox"), "#!/bin/sh\nif [ \"$1\" = \"--list\" ]; then\n  printf 'sh\\nwget\\n'\n  exit 0\nfi\nexit 1\n", 0755)
		writePrereqFile(t, filepath.Join(prefix, "sbin/busybox"), "#!/bin/sh\nif [ \"$1\" = \"--list\" ]; then\n  printf 'sh\\nflock\\nwget\\n'\n  exit 0\nfi\nexit 1\n", 0755)
		require.False(t, probeFlock(ctx, prefix))
	})

	t.Run("flockSearchDirs scopes system dirs to /opt", func(t *testing.T) {
		require.Equal(t,
			[]string{"/opt/bin", "/opt/sbin", "/usr/bin", "/usr/sbin", "/bin", "/sbin"},
			flockSearchDirs("/opt"),
		)
		prefix := t.TempDir()
		require.Equal(t,
			[]string{filepath.Join(prefix, "bin"), filepath.Join(prefix, "sbin")},
			flockSearchDirs(prefix),
		)
	})
}

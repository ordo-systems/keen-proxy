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
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func writePrereqFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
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
	if m == nil {
		t.Fatal("NewAt returned nil")
	}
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
	if got.Applicable || got.Ready || got.CanInstall || got.OpkgAvailable || got.ConfigUnreadable || got.Packages == nil || len(got.Packages) != 0 || got.ConfigIssues == nil || len(got.ConfigIssues) != 0 {
		t.Fatalf("nil manager: unexpected status %+v", got)
	}
	if _, err := nilMgr.InstallEntwarePrereqs(ctx); !errors.Is(err, ErrEntwarePrereqsUnavailable) {
		t.Fatalf("nil manager install: got %v, want ErrEntwarePrereqsUnavailable", err)
	}

	for _, tc := range []struct {
		name, platform, arch string
	}{
		{name: "openwrt", platform: "openwrt", arch: "arm64"},
		{name: "entware 386", platform: "entware", arch: "386"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, _ := newEntwarePrereqManager(t, tc.platform, tc.arch)
			status := m.EntwarePrereqs(ctx)
			if status.Applicable || status.Packages == nil || len(status.Packages) != 0 || status.ConfigIssues == nil || len(status.ConfigIssues) != 0 {
				t.Fatalf("unexpected status: %+v", status)
			}
			if _, err := m.InstallEntwarePrereqs(ctx); !errors.Is(err, ErrEntwarePrereqsUnavailable) {
				t.Fatalf("install: got %v, want ErrEntwarePrereqsUnavailable", err)
			}
		})
	}
}

func TestEntwarePrereqsProbeStates(t *testing.T) {
	ctx := context.Background()
	m, prefix := newEntwarePrereqManager(t, "entware", "arm64")

	// Nothing installed, no opkg, missing opkg.conf.
	status := m.EntwarePrereqs(ctx)
	if !status.Applicable || status.Ready || status.CanInstall || status.OpkgAvailable || !status.ConfigUnreadable {
		t.Fatalf("empty prefix: unexpected status %+v", status)
	}
	wantNames := []string{"openssl-util", "wget-ssl", "ca-bundle", "curl"}
	if len(status.Packages) != len(wantNames) {
		t.Fatalf("expected %d packages, got %+v", len(wantNames), status.Packages)
	}
	for i, name := range wantNames {
		if status.Packages[i].Name != name || status.Packages[i].Installed {
			t.Fatalf("package %d: got %+v, want %s uninstalled", i, status.Packages[i], name)
		}
	}

	// Add opkg, clean opkg.conf, wget-nossl (no +https), symlink ca-bundle, non-executable curl.
	writeCleanOpkgConf(t, prefix)
	writePrereqFile(t, filepath.Join(prefix, "bin/opkg"), "#!/bin/sh\nexit 0\n", 0755)
	writePrereqFile(t, filepath.Join(prefix, "bin/wget"), "#!/bin/sh\necho 'GNU Wget 1.21 built on linux-gnu.'\necho '-https +ipv6'\n", 0755)
	realCA := filepath.Join(prefix, "etc/ssl/certs/real.crt")
	writePrereqFile(t, realCA, "-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n", 0644)
	if err := os.Symlink(realCA, filepath.Join(prefix, "etc/ssl/certs/ca-certificates.crt")); err != nil {
		t.Fatal(err)
	}
	writePrereqFile(t, filepath.Join(prefix, "bin/curl"), "#!/bin/sh\n", 0644)

	status = m.EntwarePrereqs(ctx)
	if !status.OpkgAvailable || status.ConfigUnreadable || status.Ready || !status.CanInstall {
		t.Fatalf("partial prefix: unexpected status %+v", status)
	}
	for _, pkg := range status.Packages {
		if pkg.Installed {
			t.Fatalf("expected %s to be rejected, got installed: %+v", pkg.Name, status.Packages)
		}
	}

	// Replace with valid openssl, wget-ssl (+https), regular non-empty ca-bundle, executable curl.
	writePrereqFile(t, filepath.Join(prefix, "bin/openssl"), "#!/bin/sh\nexit 0\n", 0755)
	writePrereqFile(t, filepath.Join(prefix, "bin/wget"), "#!/bin/sh\necho 'GNU Wget 1.21 built on linux-gnu.'\necho '+digest +https +ipv6'\n", 0755)
	if err := os.Remove(filepath.Join(prefix, "etc/ssl/certs/ca-certificates.crt")); err != nil {
		t.Fatal(err)
	}
	writePrereqFile(t, filepath.Join(prefix, "etc/ssl/certs/ca-certificates.crt"), "-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n", 0644)
	if err := os.Chmod(filepath.Join(prefix, "bin/curl"), 0755); err != nil {
		t.Fatal(err)
	}

	status = m.EntwarePrereqs(ctx)
	if !status.Applicable || !status.OpkgAvailable || status.ConfigUnreadable || !status.Ready || status.CanInstall {
		t.Fatalf("ready prefix: unexpected status %+v", status)
	}
	for _, pkg := range status.Packages {
		if !pkg.Installed {
			t.Fatalf("expected %s installed, got %+v", pkg.Name, status.Packages)
		}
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
		if !reflect.DeepEqual(status.ConfigIssues, want) {
			t.Fatalf("got config issues %v, want %v", status.ConfigIssues, want)
		}
		if status.ConfigUnreadable || status.Ready || status.CanInstall {
			t.Fatalf("config issues must block ready and can_install: %+v", status)
		}
		if _, err := m.InstallEntwarePrereqs(ctx); !errors.Is(err, ErrEntwarePrereqsUnavailable) {
			t.Fatalf("install with config issues: got %v, want ErrEntwarePrereqsUnavailable", err)
		}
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
				if err := os.MkdirAll(filepath.Join(prefix, "etc"), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, filepath.Join(prefix, "etc/opkg.conf")); err != nil {
					t.Fatal(err)
				}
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
				if err := os.MkdirAll(targetDir, 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(targetDir, filepath.Join(prefix, "etc/opkg")); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "symlink etc/opkg/*.conf",
			setup: func(t *testing.T, prefix string) {
				writeCleanOpkgConf(t, prefix)
				target := filepath.Join(prefix, "tmp/evil.conf")
				writePrereqFile(t, target, "dest root /\n", 0644)
				if err := os.MkdirAll(filepath.Join(prefix, "etc/opkg"), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, filepath.Join(prefix, "etc/opkg/symlink.conf")); err != nil {
					t.Fatal(err)
				}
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
			if !status.ConfigUnreadable || status.Ready || status.CanInstall {
				t.Fatalf("expected ConfigUnreadable=true, Ready=false, CanInstall=false; got %+v", status)
			}
			if _, err := m.InstallEntwarePrereqs(ctx); !errors.Is(err, ErrEntwarePrereqsUnavailable) {
				t.Fatalf("install with unreadable config: got %v, want ErrEntwarePrereqsUnavailable", err)
			}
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
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Close()

		if _, err := m.InstallEntwarePrereqs(ctx); !errors.Is(err, ErrBusy) {
			t.Fatalf("locked install: got %v, want ErrBusy", err)
		}
	})

	t.Run("pending transaction returns ErrBusy", func(t *testing.T) {
		m, prefix := newEntwarePrereqManager(t, "entware", "arm64")
		writeCleanOpkgConf(t, prefix)
		writePrereqFile(t, filepath.Join(prefix, "bin/opkg"), "#!/bin/sh\nexit 0\n", 0755)
		writePrereqFile(t, filepath.Join(filepath.Dir(m.metadata), "package-install-in-progress"), "pending\n", 0600)

		if _, err := m.InstallEntwarePrereqs(ctx); !errors.Is(err, ErrBusy) {
			t.Fatalf("pending transaction install: got %v, want ErrBusy", err)
		}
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

		status, err := m.InstallEntwarePrereqs(ctx)
		if err != nil {
			t.Fatalf("idempotent install returned error: %v", err)
		}
		if !status.Ready || status.CanInstall {
			t.Fatalf("unexpected status: %+v", status)
		}
		if _, err := os.Stat(calledMarker); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("opkg should not have been called when all prerequisites are present")
		}
	})
}

func TestEntwarePrereqsInstallMissingOnlyAndCleanEnv(t *testing.T) {
	ctx := context.Background()
	t.Setenv("OPKG_CONF_DIR", "/tmp/poison-opkg-conf")
	t.Setenv("OFFLINE_ROOT", "/tmp/poison-offline-root")

	m, prefix := newEntwarePrereqManager(t, "entware", "arm64")
	writeCleanOpkgConf(t, prefix)
	// Pre-install curl and ca-bundle; leave openssl-util and wget-ssl missing.
	writePrereqFile(t, filepath.Join(prefix, "bin/curl"), "#!/bin/sh\nexit 0\n", 0755)
	writePrereqFile(t, filepath.Join(prefix, "etc/ssl/certs/ca-certificates.crt"), "CERT\n", 0644)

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
	if err != nil {
		t.Fatalf("install failed: %v", err)
	}
	if !status.Ready || status.CanInstall {
		t.Fatalf("expected ready after install, got %+v", status)
	}

	rawLog, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	gotLines := strings.Split(strings.TrimSpace(string(rawLog)), "\n")
	wantLines := []string{"update", "install openssl-util wget-ssl"}
	if !reflect.DeepEqual(gotLines, wantLines) {
		t.Fatalf("opkg invocations = %q, want %q", gotLines, wantLines)
	}

	rawEnv, err := os.ReadFile(envFile)
	if err != nil {
		t.Fatal(err)
	}
	envText := string(rawEnv)
	if strings.Contains(envText, "OPKG_CONF_DIR=") || strings.Contains(envText, "OFFLINE_ROOT=") {
		t.Fatalf("poisoned env leaked into opkg: %s", envText)
	}
	wantPathPrefix := "PATH=" + filepath.Join(prefix, "bin") + ":" + filepath.Join(prefix, "sbin") + ":"
	if !strings.Contains(envText, wantPathPrefix) || !strings.Contains(envText, "LC_ALL=C") {
		t.Fatalf("unexpected opkg env: %s", envText)
	}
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
	if err == nil || err.Error() != "opkg update reported a signature verification failure" {
		t.Fatalf("got err=%v, want signature verification failure", err)
	}
	if _, statErr := os.Stat(installCalled); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("opkg install must not run after opkg update signature failure")
	}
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
		if err == nil {
			t.Fatal("expected error from failing opkg update")
		}
		if status.Ready {
			t.Fatalf("status must not be ready: %+v", status)
		}
		if err.Error() != "opkg update failed (exit 1)" {
			t.Fatalf("got err=%q, want %q", err.Error(), "opkg update failed (exit 1)")
		}
		combined := err.Error() + "\n" + logBuf.String()
		if strings.Contains(combined, "TOP_SECRET_TOKEN") || strings.Contains(combined, "private-feed.example") {
			t.Fatalf("private feed details leaked: %s", combined)
		}
	})

	t.Run("opkg lock conflict classified", func(t *testing.T) {
		m, prefix := newEntwarePrereqManager(t, "entware", "arm64")
		writeCleanOpkgConf(t, prefix)
		writePrereqFile(t, filepath.Join(prefix, "bin/opkg"), "#!/bin/sh\necho 'Collected errors:\n * opkg_lock: Could not lock /opt/var/lock/opkg.lock: Resource temporarily unavailable.' >&2\nexit 255\n", 0755)

		_, err := m.InstallEntwarePrereqs(ctx)
		if err == nil || err.Error() != "opkg is locked by another process" {
			t.Fatalf("got err=%v, want lock error", err)
		}
	})

	t.Run("opkg install exit code classified", func(t *testing.T) {
		m, prefix := newEntwarePrereqManager(t, "entware", "arm64")
		writeCleanOpkgConf(t, prefix)
		writePrereqFile(t, filepath.Join(prefix, "bin/opkg"), "#!/bin/sh\nif [ \"$1\" = \"update\" ]; then exit 0; fi\necho 'Cannot install https://user:TOP_SECRET_TOKEN@private-feed.example/pkg.ipk' >&2\nexit 2\n", 0755)

		_, err := m.InstallEntwarePrereqs(ctx)
		if err == nil || err.Error() != "opkg install failed (exit 2)" {
			t.Fatalf("got err=%v, want 'opkg install failed (exit 2)'", err)
		}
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
	if err == nil || err.Error() != "opkg update timed out" {
		t.Fatalf("got err=%v, want 'opkg update timed out'", err)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("timeout did not promptly terminate process group: elapsed=%v", elapsed)
	}

	// Exclusive job lock must be released immediately after timeout.
	lock, lockErr := m.lock(unix.LOCK_EX)
	if lockErr != nil {
		t.Fatalf("job.lock remained held after timeout: %v", lockErr)
	}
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
	if err != nil {
		t.Fatalf("read child pid file %s: %v", pidFile, err)
	}
	pid := strings.TrimSpace(string(rawPID))
	if !isASCIIUnsigned(pid) {
		t.Fatalf("invalid child pid %q", pid)
	}
	stat, err := os.ReadFile("/proc/" + pid + "/stat")
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		t.Fatalf("read /proc/%s/stat: %v", pid, err)
	}
	idx := bytes.LastIndexByte(stat, ')')
	if idx >= 0 && idx+1 < len(stat) {
		fields := strings.Fields(string(stat[idx+1:]))
		if len(fields) >= 1 && (fields[0] == "Z" || fields[0] == "X") {
			return
		}
	}
	t.Fatalf("child pid %s remained live after timeout cleanup: %s", pid, strings.TrimSpace(string(stat)))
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
			if got := statLineLiveInPGRP([]byte(tc.line), tc.pgrp); got != tc.want {
				t.Fatalf("statLineLiveInPGRP(%q, %q) = %v, want %v", tc.line, tc.pgrp, got, tc.want)
			}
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
		if err != nil {
			t.Fatalf("install failed despite independent larger budget: %v", err)
		}
		if !status.Ready || status.CanInstall {
			t.Fatalf("expected ready after install, got %+v", status)
		}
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
		if err == nil || err.Error() != "opkg install timed out" {
			t.Fatalf("got err=%v, want 'opkg install timed out'", err)
		}
		if elapsed > 1200*time.Millisecond {
			t.Fatalf("install timeout did not promptly terminate under install budget: elapsed=%v", elapsed)
		}
		lock, lockErr := m.lock(unix.LOCK_EX)
		if lockErr != nil {
			t.Fatalf("job.lock remained held after install timeout: %v", lockErr)
		}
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
		if err == nil || err.Error() != "opkg update timed out" {
			t.Fatalf("got err=%v, want 'opkg update timed out'", err)
		}
		raw, readErr := os.ReadFile(marker)
		if readErr != nil || string(raw) != "term" {
			t.Fatalf("expected SIGTERM trap to write marker before SIGKILL; read=%q err=%v", string(raw), readErr)
		}
		if elapsed >= 1800*time.Millisecond {
			t.Fatalf("expected graceful SIGTERM exit before grace expired, elapsed=%v", elapsed)
		}
		lock, lockErr := m.lock(unix.LOCK_EX)
		if lockErr != nil {
			t.Fatalf("job.lock remained held after SIGTERM timeout: %v", lockErr)
		}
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
		if err == nil || err.Error() != "opkg update timed out" {
			t.Fatalf("got err=%v, want 'opkg update timed out'", err)
		}
		if elapsed < 500*time.Millisecond {
			t.Fatalf("killed before timeout+grace elapsed: elapsed=%v", elapsed)
		}
		if elapsed > 2500*time.Millisecond {
			t.Fatalf("SIGKILL escalation did not promptly reap stubborn process group: elapsed=%v", elapsed)
		}
		assertProcNotLive(t, childPIDFile)
		lock, lockErr := m.lock(unix.LOCK_EX)
		if lockErr != nil {
			t.Fatalf("job.lock remained held after SIGKILL escalation: %v", lockErr)
		}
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
		if err == nil || err.Error() != "opkg update timed out" {
			t.Fatalf("got err=%v, want 'opkg update timed out'", err)
		}
		if elapsed < 500*time.Millisecond {
			t.Fatalf("returned before grace+SIGKILL for surviving detached child: elapsed=%v", elapsed)
		}
		if elapsed > 2500*time.Millisecond {
			t.Fatalf("SIGKILL escalation did not promptly kill detached child: elapsed=%v", elapsed)
		}
		assertProcNotLive(t, childPIDFile)
		lock, lockErr := m.lock(unix.LOCK_EX)
		if lockErr != nil {
			t.Fatalf("job.lock remained held after detached child cleanup: %v", lockErr)
		}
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
		if err == nil || err.Error() != "opkg update timed out" {
			t.Fatalf("got err=%v, want 'opkg update timed out'", err)
		}
		if elapsed < 500*time.Millisecond {
			t.Fatalf("returned before phase timeout+grace elapsed: elapsed=%v", elapsed)
		}
		if elapsed > 2500*time.Millisecond {
			t.Fatalf("SIGKILL escalation did not promptly kill pipe-holding child: elapsed=%v", elapsed)
		}
		assertProcNotLive(t, childPIDFile)
		lock, lockErr := m.lock(unix.LOCK_EX)
		if lockErr != nil {
			t.Fatalf("job.lock remained held after pipe-holding child cleanup: %v", lockErr)
		}
		_ = lock.Close()
	})
}

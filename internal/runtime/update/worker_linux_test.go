//go:build linux

package update

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/ordo-systems/keen-proxy/tools"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestStatusPackageTransactionPending(t *testing.T) {
	const privateDetail = "fixture-only installer detail"
	for _, tc := range []struct {
		name, marker, owner, job, wantJob string
		locked, pending, managed          bool
		blocked                           error
	}{
		{name: "failed migration with owner", marker: "migration-in-progress", owner: "keenproxy", job: "failed", wantJob: "failed", pending: true, managed: true, blocked: ErrBusy},
		{name: "interrupted install with owner", marker: "package-install-in-progress", owner: "keenproxy-lite", job: "running", wantJob: "failed", pending: true, managed: true, blocked: ErrBusy},
		{name: "migration without a job", marker: "migration-in-progress", pending: true, blocked: ErrBusy},
		{name: "running install with owner", marker: "package-install-in-progress", owner: "keenproxy", job: "running", wantJob: "running", locked: true, pending: true, managed: true, blocked: ErrBusy},
		{name: "unrelated installer lock", job: "running", wantJob: "running", locked: true},
		{name: "invalid owner without a transaction", owner: privateDetail, blocked: ErrUnavailable},
		{name: "valid owner without a transaction", owner: "keenproxy", managed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := fixtureManager(t)
			if tc.marker != "" {
				writeTreeFile(t, filepath.Join(m.dir, tc.marker), privateDetail, 0600)
			}
			if tc.owner != "" {
				writeTreeFile(t, filepath.Join(m.dir, "package-owner"), tc.owner+"\n", 0600)
			}
			if tc.job != "" {
				writeTreeFile(t, filepath.Join(m.dir, "job"), tc.job+" v0.5.0\n", 0600)
				writeTreeFile(t, filepath.Join(m.dir, "installer.log"), privateDetail, 0600)
			}
			if tc.locked {
				lock, err := m.lock(unix.LOCK_EX)
				require.NoError(t, err)
				defer lock.Close()
			}
			status := m.Status()
			require.Equal(t, tc.blocked == nil, status.Available, "wrong update availability: %+v", status)
			require.Equal(t, tc.managed, status.PackageManaged, "wrong update availability: %+v", status)
			require.False(t, status.PackageMigrationAvailable, "wrong update availability: %+v", status)
			if tc.wantJob == "" {
				require.Nil(t, status.Job, "unexpected job")
			} else {
				require.NotNil(t, status.Job, "want %s v0.5.0", tc.wantJob)
				require.Equal(t, Job{State: tc.wantJob, Target: "v0.5.0"}, *status.Job)
			}
			wire, err := json.Marshal(status)
			require.NoError(t, err)
			var fields map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(wire, &fields))
			field, present := fields["package_transaction_pending"]
			assert.Equal(t, tc.pending, present, "want package_transaction_pending true=%t (omitted otherwise), got %s", tc.pending, wire)
			if present {
				assert.Equal(t, "true", string(field), "want package_transaction_pending true=%t (omitted otherwise), got %s", tc.pending, wire)
			}
			assert.NotContains(t, string(wire), privateDetail, "update status leaked installer details")
			if tc.marker != "" {
				assert.NotContains(t, string(wire), tc.marker, "update status leaked installer details")
			}
			if tc.blocked != nil {
				assert.ErrorIs(t, m.SetPreferences(Preferences{Time: "08:00"}), tc.blocked, "schedule change")
			}
		})
	}
}

func TestEntwareUpdaterRequiresSupportedManagedPaths(t *testing.T) {
	root := t.TempDir()
	exe := filepath.Join(root, "bin/keenproxy")
	config := filepath.Join(root, "etc/keenproxy/config.yaml")
	service := filepath.Join(root, "etc/init.d/S99keenproxy")
	require.NoError(t, os.MkdirAll(filepath.Dir(service), 0700))
	require.NoError(t, os.MkdirAll(filepath.Dir(exe), 0700))
	require.NoError(t, os.WriteFile(exe, nil, 0700))
	require.Nil(t, NewManaged(config, slog.Default()), "unmanaged binary exposed the Entware updater")
	require.Nil(t, newEntware(root, exe, config, "arm64", slog.Default()), "unmanaged installation exposed the updater")
	require.NoError(t, os.WriteFile(service, nil, 0700))
	require.NotNil(t, newEntware(root, exe, config, "amd64", slog.Default()), "amd64 managed installation was rejected")
	require.Nil(t, newEntware(root, exe, config, "riscv64", slog.Default()), "unsupported architecture exposed the updater")
	m := newEntware(root, exe, config, "mipsle", slog.Default())
	require.NotNil(t, m, "managed updater should wait for a release record")
	require.False(t, m.Status().Available, "managed updater should wait for a release record")
}

func TestDetachedInstallerKeepsLockAndPublishesResult(t *testing.T) {
	m := &Manager{dir: t.TempDir(), shell: "/bin/sh"}
	m.prefix = m.dir
	gate := filepath.Join(m.dir, "proceed")
	// Ensure an assertion failure cannot strand the fixture process.
	t.Cleanup(func() { _ = os.WriteFile(gate, nil, 0600) })
	script := []byte(`
[ "$*" = '--version v0.4.0 --expect-current v0.3.0 --expect-variant lite --no-pkg-install --lite' ] || exit 1
[ ! -e /proc/self/fd/3 ] || exit 1
for try in 1 2 3 4 5 6 7 8 9 10; do
    [ ! -f "$KEENPROXY_PREFIX/proceed" ] || exit 0
    sleep 1
done
exit 1
`)
	current := installState{Current: "v0.3.0", Variant: "lite"}
	target := releaseIdentity{tag: "v0.4.0", variant: "lite"}
	require.NoError(t, m.startWorker(current, target, script, false))
	restarted := &Manager{dir: m.dir}
	job := restarted.job()
	require.NotNil(t, job, "restarted API lost the active job")
	require.Equal(t, "running", job.State, "restarted API lost the active job: %+v", job)
	require.ErrorIs(t, m.startWorker(current, target, script, false), ErrBusy, "second install should be blocked")
	err := restarted.WithoutInstall(func() error {
		assert.Fail(t, "maintenance action ran concurrently with detached installer")
		return nil
	})
	require.ErrorIs(t, err, ErrBusy, "maintenance action should be blocked")
	require.NoError(t, os.WriteFile(gate, nil, 0600))
	awaitWorkerResult(t, restarted, "success", "v0.4.0")

	require.NoError(t, m.startWorker(current, releaseIdentity{tag: "v0.5.0", variant: "lite"}, []byte("exit 1\n"), false))
	awaitWorkerResult(t, restarted, "failed", "v0.5.0")
}

func TestMaintenanceReservationExcludesWorkerAndReleasesOnError(t *testing.T) {
	m := &Manager{dir: t.TempDir(), shell: "/bin/sh"}
	current := installState{Current: "v0.3.0", Variant: "lite"}
	target := releaseIdentity{tag: "v0.4.0", variant: "lite"}
	failed := errors.New("maintenance failed")
	require.NoError(t, os.WriteFile(filepath.Join(m.dir, "job"), []byte("running v0.4.0\n"), 0600))
	err := m.WithoutInstall(func() error {
		job := m.job()
		if assert.NotNil(t, job, "interrupted update appeared active while maintenance held the lock") {
			assert.Equal(t, "failed", job.State, "interrupted update appeared active while maintenance held the lock: %+v", job)
		}
		assert.ErrorIs(t, m.startWorker(current, target, []byte("exit 0\n"), false), ErrBusy, "installer should be blocked during maintenance")
		return failed
	})
	require.ErrorIs(t, err, failed, "expected maintenance error")
	require.NoError(t, m.startWorker(current, target, []byte("exit 0\n"), false), "maintenance reservation leaked")
	awaitWorkerResult(t, m, "success", "v0.4.0")
}

func awaitWorkerResult(t *testing.T, m *Manager, want, target string) {
	t.Helper()
	until := time.Now().Add(4 * time.Second)
	for time.Now().Before(until) {
		job := m.job()
		if job != nil && job.State == want && job.Target == target {
			// The status write precedes the outer shell closing its lock.
			if f, err := m.lock(unix.LOCK_SH); err == nil {
				f.Close()
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	log, _ := os.ReadFile(filepath.Join(m.dir, "installer.log"))
	require.FailNowf(t, "worker result timeout", "worker result = %+v, want %s for %s; installer log: %s", m.job(), want, target, log)
}

func TestEntwareWorkerReplacesInheritedNativeEnvironment(t *testing.T) {
	t.Setenv("KEENPROXY_PLATFORM", "openwrt")
	t.Setenv("KEENPROXY_PREFIX", "/")
	root, exe, config := entwareTree(t)
	require.NoError(t, os.Symlink("/bin/sh", filepath.Join(root, "bin/sh")))
	m := newEntware(root, exe, config, "arm64", slog.Default())
	require.NotNil(t, m, "Entware manager did not keep its own platform and paths")
	require.Equal(t, "entware", m.platform, "Entware manager did not keep its own platform and paths: %+v", m)
	require.Equal(t, root, m.prefix, "Entware manager did not keep its own platform and paths: %+v", m)
	require.Equal(t, filepath.Join(root, "var/lib/keenproxy/updates"), m.dir, "Entware manager did not keep its own platform and paths: %+v", m)
	require.Equal(t, filepath.Join(root, "bin/sh"), m.shell, "Entware manager did not keep its own platform and paths: %+v", m)
	// Bake the output path so a wrong inherited prefix cannot write to /.
	seen := filepath.Join(m.dir, "seen-env")
	script := []byte(fmt.Sprintf("printf '%%s %%s\\n' \"$KEENPROXY_PLATFORM\" \"$KEENPROXY_PREFIX\" > '%s'\n", seen))
	require.NoError(t, m.startWorker(installState{Current: "v0.3.0", Variant: "full"}, releaseIdentity{tag: "v0.4.0", variant: "full"}, script, false))
	awaitWorkerResult(t, m, "success", "v0.4.0")
	body, err := os.ReadFile(seen)
	require.NoError(t, err)
	require.Equal(t, "entware "+root+"\n", string(body), "worker environment")
}

func TestMappedArchitectureSelectsPublishedAsset(t *testing.T) {
	root, exe, config := entwareTree(t)
	m := newEntware(root, exe, config, "arm", slog.Default())
	require.NotNil(t, m, "Go arm was not published as armv5")
	require.Equal(t, "armv5", m.arch, "Go arm was not published as armv5: %+v", m)
	require.NoError(t, os.MkdirAll(filepath.Dir(m.metadata), 0700))
	require.NoError(t, os.WriteFile(m.metadata, []byte("current v0.4.0\nvariant full\n"), 0600))
	serve := func(names ...string) {
		t.Helper()
		m.checked = time.Time{}
		body := releaseAssetBody("v0.5.0", names...)
		m.client = &http.Client{Transport: releaseTransport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
	}
	serve("keenproxy-linux-arm", "S99keenproxy", "install.sh", "SHA256SUMS")
	m.Check(context.Background(), true)
	status := m.Status()
	require.Empty(t, status.Latest, "Go arm asset was accepted: %+v", status)
	require.True(t, status.CheckFailed, "Go arm asset was accepted: %+v", status)
	serve("keenproxy-linux-armv5", "S99keenproxy", "install.sh", "SHA256SUMS")
	m.Check(context.Background(), true)
	status = m.Status()
	require.Equal(t, "v0.5.0", status.Latest, "published armv5 release was not advertised: %+v", status)
	require.False(t, status.CheckFailed, "published armv5 release was not advertised: %+v", status)

	nativeRoot, nativeExe, nativeConfig := openWrtTree(t)
	native := newOpenWrt(nativeRoot, nativeExe, nativeConfig, "mips", slog.Default())
	require.NotNil(t, native, "Go mips was not published as mipsbe")
	require.Equal(t, "mipsbe", native.arch, "Go mips was not published as mipsbe: %+v", native)
	require.Equal(t, "openwrt", native.platform, "Go mips was not published as mipsbe: %+v", native)
	require.NoError(t, os.WriteFile(native.metadata, []byte("current v0.4.0\nvariant lite\n"), 0600))
	native.client = &http.Client{Transport: releaseTransport(func(*http.Request) (*http.Response, error) {
		body := releaseAssetBody("v0.5.0", "keenproxy-lite-linux-mips", "SHA256SUMS", "keenproxy.openwrt")
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	native.Check(context.Background(), true)
	require.Empty(t, native.Status().Latest, "Go mips asset was accepted instead of mipsbe")
	native.checked = time.Time{}
	native.client = &http.Client{Transport: releaseTransport(func(*http.Request) (*http.Response, error) {
		body := releaseAssetBody("v0.5.0", "keenproxy-lite-linux-mipsbe", "SHA256SUMS", "keenproxy.openwrt")
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	native.Check(context.Background(), true)
	status = native.Status()
	require.Equal(t, "v0.5.0", status.Latest, "published mipsbe release was not advertised: %+v", status)
	require.False(t, status.CheckFailed, "published mipsbe release was not advertised: %+v", status)
}

func TestOpenWrtUpdaterRequiresOwnedPaths(t *testing.T) {
	root, exe, config := openWrtTree(t)
	m := newOpenWrt(root, exe, config, "amd64", slog.Default())
	require.NotNil(t, m, "owned native installation was not recognized")
	require.Equal(t, "openwrt", m.platform, "owned native installation was not recognized: %+v", m)
	require.Equal(t, "amd64", m.arch, "owned native installation was not recognized: %+v", m)
	require.Equal(t, root, m.prefix, "owned native installation was not recognized: %+v", m)
	require.Equal(t, filepath.Join(root, "usr/share/keenproxy/updates"), m.dir, "owned native installation was not recognized: %+v", m)
	require.Equal(t, filepath.Join(root, "usr/share/keenproxy/release"), m.metadata, "owned native installation was not recognized: %+v", m)
	require.Equal(t, filepath.Join(root, "bin/sh"), m.shell, "owned native installation was not recognized: %+v", m)
	_, err := os.Stat(filepath.Join(root, "var/lib/keenproxy/updates"))
	require.ErrorIs(t, err, os.ErrNotExist, "native constructor created var/lib updater state")
	for _, arch := range []string{"386", "arm64", "mipsle"} {
		got := newOpenWrt(root, exe, config, arch, slog.Default())
		require.NotNil(t, got, "published Go arch %s was rejected", arch)
		require.Equal(t, arch, got.arch, "published Go arch %s was rejected: %+v", arch, got)
	}
	got := newOpenWrt(root, exe, config, "arm", slog.Default())
	require.NotNil(t, got, "Go arm was not published as armv5")
	require.Equal(t, "armv5", got.arch, "Go arm was not published as armv5: %+v", got)
	got = newOpenWrt(root, exe, config, "mips", slog.Default())
	require.NotNil(t, got, "Go mips was not published as mipsbe")
	require.Equal(t, "mipsbe", got.arch, "Go mips was not published as mipsbe: %+v", got)
	for _, arch := range []string{"armv5", "armv7", "mips64le", "mipsbe", "riscv64"} {
		require.Nil(t, newOpenWrt(root, exe, config, arch, slog.Default()), "unsupported or unmapped architecture %s exposed the native updater", arch)
	}

	reject := func(name string, breakTree func(t *testing.T, root string)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			root, exe, config := openWrtTree(t)
			breakTree(t, root)
			require.Nil(t, newOpenWrt(root, exe, config, "arm64", slog.Default()), "unsafe native installation exposed the updater")
		})
	}
	reject("missing marker", func(t *testing.T, root string) {
		writeTreeFile(t, filepath.Join(root, "etc/init.d/keenproxy"), "#!/bin/sh\n", 0755)
	})
	reject("marker not a whole line", func(t *testing.T, root string) {
		writeTreeFile(t, filepath.Join(root, "etc/init.d/keenproxy"), "# KeenProxy OpenWrt service extra\n", 0755)
	})
	reject("Entware marker", func(t *testing.T, root string) {
		writeTreeFile(t, filepath.Join(root, "etc/init.d/keenproxy"), "# KeenProxy Entware service\n", 0755)
	})
	reject("service symlink", func(t *testing.T, root string) {
		replaceWithSymlink(t, filepath.Join(root, "etc/init.d/keenproxy"), "# KeenProxy OpenWrt service\n", 0755)
	})
	reject("service not executable", func(t *testing.T, root string) {
		require.NoError(t, os.Chmod(filepath.Join(root, "etc/init.d/keenproxy"), 0644))
	})
	t.Run("wrong config", func(t *testing.T) {
		root, exe, config := openWrtTree(t)
		require.Nil(t, newOpenWrt(root, exe, config+".bak", "arm64", slog.Default()), "unmanaged config exposed the native updater")
	})
	t.Run("wrong executable", func(t *testing.T) {
		root, _, config := openWrtTree(t)
		other := filepath.Join(root, "usr/bin/other")
		writeTreeFile(t, other, "", 0755)
		resolved, err := filepath.EvalSymlinks(other)
		require.NoError(t, err)
		require.Nil(t, newOpenWrt(root, resolved, config, "arm64", slog.Default()), "unmanaged executable exposed the native updater")
	})
	reject("missing openwrt release", func(t *testing.T, root string) {
		require.NoError(t, os.Remove(filepath.Join(root, "etc/openwrt_release")))
	})
	reject("openwrt release without id", func(t *testing.T, root string) {
		writeTreeFile(t, filepath.Join(root, "etc/openwrt_release"), "DISTRIB_ID='Keenetic'\n", 0644)
	})
	reject("openwrt release symlink", func(t *testing.T, root string) {
		replaceWithSymlink(t, filepath.Join(root, "etc/openwrt_release"), "DISTRIB_ID='OpenWrt'\n", 0644)
	})
	reject("missing procd", func(t *testing.T, root string) {
		require.NoError(t, os.Remove(filepath.Join(root, "sbin/procd")))
	})
	reject("procd not executable", func(t *testing.T, root string) {
		require.NoError(t, os.Chmod(filepath.Join(root, "sbin/procd"), 0644))
	})
	reject("procd symlink", func(t *testing.T, root string) {
		replaceWithSymlink(t, filepath.Join(root, "sbin/procd"), "", 0755)
	})
	reject("missing rc.common", func(t *testing.T, root string) {
		require.NoError(t, os.Remove(filepath.Join(root, "etc/rc.common")))
	})
	reject("rc.common not executable", func(t *testing.T, root string) {
		require.NoError(t, os.Chmod(filepath.Join(root, "etc/rc.common"), 0644))
	})
	reject("rc.common symlink", func(t *testing.T, root string) {
		replaceWithSymlink(t, filepath.Join(root, "etc/rc.common"), "#!/bin/sh\n", 0644)
	})
}

func TestManagedSelectionPrefersExistingEntware(t *testing.T) {
	entware, entwareExe, entwareConfig := entwareTree(t)
	native, nativeExe, nativeConfig := openWrtTree(t)
	got := newManagedAt(entware, native, entwareExe, entwareConfig, "amd64", slog.Default())
	require.NotNil(t, got, "existing Entware installation was not selected")
	require.Equal(t, "entware", got.platform, "existing Entware installation was not selected: %+v", got)
	require.Equal(t, entware, got.prefix, "existing Entware installation was not selected: %+v", got)
	require.Equal(t, filepath.Join(entware, "var/lib/keenproxy/updates"), got.dir, "existing Entware installation was not selected: %+v", got)
	got = newManagedAt(entware, native, nativeExe, nativeConfig, "mips", slog.Default())
	require.NotNil(t, got, "native installation was not selected")
	require.Equal(t, "openwrt", got.platform, "native installation was not selected: %+v", got)
	require.Equal(t, native, got.prefix, "native installation was not selected: %+v", got)
	require.Equal(t, "mipsbe", got.arch, "native installation was not selected: %+v", got)
	require.Equal(t, filepath.Join(native, "usr/share/keenproxy/updates"), got.dir, "native installation was not selected: %+v", got)
	require.Nil(t, newManagedAt(entware, native, entwareExe, nativeConfig, "arm64", slog.Default()), "mixed Entware executable and native config was accepted")
}

func TestNativeUpdaterLifecyclePersistsJobAndPlatform(t *testing.T) {
	root, exe, config := openWrtTree(t)
	require.NoError(t, os.Symlink("/bin/sh", filepath.Join(root, "bin/sh")))
	m := newOpenWrt(root, exe, config, "arm64", slog.Default())
	require.NotNil(t, m, "owned native installation was rejected")
	require.Equal(t, filepath.Join(root, "usr/share/keenproxy/updates"), m.dir, "native persistent paths were not used: %+v", m)
	require.Equal(t, filepath.Join(root, "usr/share/keenproxy/release"), m.metadata, "native persistent paths were not used: %+v", m)
	require.Equal(t, filepath.Join(root, "bin/sh"), m.shell, "native persistent paths were not used: %+v", m)
	_, err := os.Stat(filepath.Join(root, "var/lib/keenproxy/updates"))
	require.ErrorIs(t, err, os.ErrNotExist, "native lifecycle used var/lib updater state")
	require.NoError(t, os.WriteFile(m.metadata, []byte("current v0.3.0\nvariant lite\n"), 0600))
	require.NoError(t, m.SetPreferences(Preferences{Enabled: true, Time: "04:15"}))
	prefs, err := os.ReadFile(filepath.Join(m.dir, "preferences.json"))
	require.NoError(t, err, "scheduler preferences were not persisted under usr/share")
	require.Contains(t, string(prefs), `"time":"04:15"`, "scheduler preferences were not persisted under usr/share")

	seen := filepath.Join(m.dir, "seen-env")
	argsPath := filepath.Join(m.dir, "seen-args")
	gate := filepath.Join(m.dir, "proceed")
	t.Cleanup(func() { _ = os.WriteFile(gate, nil, 0600) })
	script := []byte(fmt.Sprintf(`
printf '%%s %%s\n' "$KEENPROXY_PLATFORM" "$KEENPROXY_PREFIX" > '%s.tmp'
mv '%s.tmp' '%s'
printf '%%s\n' "$*" > '%s'
[ "$*" = '--version v0.4.0 --expect-current v0.3.0 --expect-variant lite --no-pkg-install' ] || exit 1
[ ! -e /proc/self/fd/3 ] || exit 1
for try in 1 2 3 4 5 6 7 8 9 10; do
    [ ! -f '%s' ] || exit 0
    sleep 1
done
exit 1
`, seen, seen, seen, argsPath, gate))
	current := installState{Current: "v0.3.0", Variant: "lite"}
	target := releaseIdentity{tag: "v0.4.0", variant: "full"}
	require.NoError(t, m.startWorker(current, target, script, false))
	_, err = os.Stat(filepath.Join(m.dir, "installer.log"))
	require.NoError(t, err, "installer log was not created in the persistent updates directory")
	deadline := time.Now().Add(4 * time.Second)
	var envBody []byte
	for time.Now().Before(deadline) {
		envBody, err = os.ReadFile(seen)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		log, _ := os.ReadFile(filepath.Join(m.dir, "installer.log"))
		require.NoError(t, err, "worker did not publish its environment; log: %s", log)
	}
	require.Equal(t, "openwrt "+root+"\n", string(envBody), "native worker environment")
	restarted := &Manager{dir: m.dir}
	job := restarted.job()
	require.NotNil(t, job, "restarted API lost the active native job")
	require.Equal(t, "running", job.State, "restarted API lost the active native job: %+v", job)
	require.Equal(t, "v0.4.0", job.Target, "restarted API lost the active native job: %+v", job)
	require.ErrorIs(t, m.startWorker(current, target, script, false), ErrBusy, "second native install should be blocked")
	require.NoError(t, os.WriteFile(gate, nil, 0600))
	awaitWorkerResult(t, restarted, "success", "v0.4.0")
	args, err := os.ReadFile(argsPath)
	require.NoError(t, err)
	require.Equal(t, "--version v0.4.0 --expect-current v0.3.0 --expect-variant lite --no-pkg-install\n", string(args), "installer arguments")
	_, err = os.Stat(filepath.Join(root, "var/lib/keenproxy/updates/job"))
	require.ErrorIs(t, err, os.ErrNotExist, "native job state was written under var/lib")
}

func TestPackageMigrationChecksReleasePlatformAndConfig(t *testing.T) {
	for _, tc := range []struct {
		name, platform, variant, managerPath, signingAsset string
	}{
		{"Entware RSA", "entware", "full", "bin/opkg", "keenproxy.pem"},
		{"OpenWrt opkg", "openwrt", "lite", "bin/opkg", "keenproxy.pub"},
		{"OpenWrt APK", "openwrt", "full", "usr/bin/apk", "keenproxy.pem"},
		{"OpenWrt APK fallback", "openwrt", "full", "sbin/apk", "keenproxy.pem"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oldInstaller := tools.PackageInstall
			tools.PackageInstall = []byte(`
[ ! -e /proc/self/fd/3 ] || exit 1
printf '%s\n' "$KEENPROXY_PLATFORM" "$@" > "$KEENPROXY_PREFIX/migration-arguments"
`)
			t.Cleanup(func() { tools.PackageInstall = oldInstaller })
			var root, config string
			var m *Manager
			var assets []string
			if tc.platform == "entware" {
				var exe string
				root, exe, config = entwareTree(t)
				writeTreeFile(t, filepath.Join(root, "etc/init.d/rc.unslung"), "", 0755)
				writeTreeFile(t, filepath.Join(root, "etc/init.d/S99keenproxy"), "# KeenProxy Entware service\n: \"$KEENPROXY_SERVICE_LOCK_TOKEN\"\n", 0755)
				writeReadyEntwarePrereqs(t, root)
				m = newEntware(root, exe, config, "arm64", slog.Default())
				assets = []string{"keenproxy-linux-arm64", "S99keenproxy", "install.sh", "SHA256SUMS"}
			} else {
				var exe string
				root, exe, config = openWrtTree(t)
				writeTreeFile(t, filepath.Join(root, "etc/init.d/keenproxy"), "# KeenProxy OpenWrt service\n: \"$KEENPROXY_SERVICE_LOCK_TOKEN\"\n", 0755)
				m = newOpenWrt(root, exe, config, "arm64", slog.Default())
				binary := "keenproxy-linux-arm64"
				if tc.variant == "lite" {
					binary = "keenproxy-lite-linux-arm64"
				}
				assets = []string{binary, "keenproxy.openwrt", "SHA256SUMS"}
			}
			require.NotNil(t, m, "standard install was not recognized")
			for _, dir := range []string{filepath.Dir(config), filepath.Dir(m.metadata), filepath.Dir(filepath.Join(root, tc.managerPath))} {
				require.NoError(t, os.MkdirAll(dir, 0755))
			}
			require.NoError(t, os.Symlink("/bin/sh", m.shell))
			writeTreeFile(t, m.metadata, "current v0.4.0\nvariant "+tc.variant+"\n", 0644)
			if tc.platform == "openwrt" {
				firmware := "24.10.5"
				if tc.managerPath != "bin/opkg" {
					firmware = "25.12.0"
				}
				writeTreeFile(t, filepath.Join(root, "etc/openwrt_release"), "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='"+firmware+"'\n", 0644)
			}
			require.ErrorIs(t, m.MigrateToPackage("v0.5.0"), ErrTarget, "migration accepted an unchecked target")
			bootstrapStarts := 0
			m.start = func(installState, releaseIdentity) error {
				bootstrapStarts++
				return nil
			}
			checkRelease := func(packageAssets ...string) {
				t.Helper()
				body := releaseAssetBody("v0.5.0", append(assets, packageAssets...)...)
				m.client = &http.Client{Transport: releaseTransport(func(*http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
				})}
				m.checked = time.Time{}
				m.Check(context.Background(), true)
			}
			assertUnavailable := func() {
				t.Helper()
				got := m.Status()
				require.Equal(t, "v0.5.0", got.Latest, "unsupported package handoff should not disable bootstrap updates or offer migration: %+v", got)
				require.False(t, got.PackageMigrationAvailable, "unsupported package handoff should not disable bootstrap updates or offer migration: %+v", got)
				require.False(t, got.PackageMigrationUnsupported, "unsupported package handoff should not disable bootstrap updates or offer migration: %+v", got)
				require.ErrorIs(t, m.MigrateToPackage("v0.5.0"), ErrMigrationUnavailable, "migration accepted without eligible assets or local prerequisites")
				before := bootstrapStarts
				require.ErrorIs(t, m.Start("v0.5.0", false), ErrMigrationUnavailable, "default update fell back to raw without eligible migration")
				require.Equal(t, before, bootstrapStarts, "default update launched raw bootstrap without eligible migration")
			}
			const cfg = "mode: redirect\n"
			writeTreeFile(t, config, cfg, 0600)
			checkRelease("package-install.sh", tc.signingAsset)
			assertUnavailable() // No local package manager.
			writeTreeFile(t, filepath.Join(root, tc.managerPath), "", 0755)
			wrongKey := "keenproxy.pub"
			if tc.signingAsset == wrongKey {
				wrongKey = "keenproxy.pem"
			}
			checkRelease("package-install.sh", wrongKey)
			assertUnavailable()
			checkRelease(tc.signingAsset)
			assertUnavailable()
			checkRelease("package-install.sh", tc.signingAsset)
			require.NoError(t, os.Remove(config))
			assertUnavailable()
			writeTreeFile(t, config+".elsewhere", cfg, 0600)
			require.NoError(t, os.Symlink(config+".elsewhere", config))
			assertUnavailable()
			require.NoError(t, os.Remove(config))
			writeTreeFile(t, config, cfg, 0600)
			if tc.managerPath == "sbin/apk" {
				// Neither the executable nor its parent may redirect the fallback.
				path := filepath.Join(root, tc.managerPath)
				replaceWithSymlink(t, path, "", 0755)
				assertUnavailable()
				require.NoError(t, os.Remove(path))
				writeTreeFile(t, path, "", 0755)
				dir := filepath.Dir(path)
				require.NoError(t, os.Rename(dir, dir+".foreign"))
				require.NoError(t, os.Symlink(dir+".foreign", dir))
				assertUnavailable()
				require.NoError(t, os.Remove(dir))
				require.NoError(t, os.Rename(dir+".foreign", dir))
			}
			got := m.Status()
			require.True(t, got.PackageMigrationAvailable, "not offering checked, eligible package migration: %+v", got)
			require.NoError(t, m.SetPreferences(Preferences{Enabled: true, Time: "04:30", MigrateToPackage: preferenceBool(false)}))
			got = m.Status()
			require.True(t, got.PackageMigrationAvailable, "saved opt-out changed eligibility or preference: %+v", got)
			require.NotNil(t, got.Preferences.MigrateToPackage, "saved opt-out changed eligibility or preference: %+v", got)
			require.False(t, *got.Preferences.MigrateToPackage, "saved opt-out changed eligibility or preference: %+v", got)
			require.NoError(t, m.Start("v0.5.0", false))
			now := time.Date(2026, 12, 14, 4, 30, 0, 0, time.Local)
			m.scheduled(context.Background(), func() time.Time { return now })
			require.Equal(t, 2, bootstrapStarts, "raw opt-out did not keep regular and scheduled updates raw")
			require.NoError(t, m.SetPreferences(Preferences{Enabled: true, Time: "04:31", MigrateToPackage: preferenceBool(true)}))
			require.NoError(t, m.Start("v0.5.0", false))
			awaitWorkerResult(t, m, "success", "v0.5.0")
			args, err := os.ReadFile(filepath.Join(root, "migration-arguments"))
			require.NoError(t, err)
			want := tc.platform + "\n--migrate\n--version\nv0.5.0\n--expect-current\nv0.4.0\n--expect-variant\n" + tc.variant + "\n"
			if tc.variant == "lite" {
				want += "--lite\n"
			}
			require.Equal(t, want, string(args), "default saved migration arguments")
			writeTreeFile(t, m.metadata, "current v0.4.0\nvariant other\n", 0644)
			require.ErrorIs(t, m.MigrateToPackage("v0.5.0"), ErrUnavailable, "migration accepted an unsupported installed variant")
			otherVariant := "full"
			if otherVariant == tc.variant {
				otherVariant = "lite"
			}
			writeTreeFile(t, m.metadata, "current v0.4.0\nvariant "+otherVariant+"\n", 0644)
			require.ErrorIs(t, m.MigrateToPackage("v0.5.0"), ErrTarget, "migration accepted a release checked for a different variant")
			writeTreeFile(t, m.metadata, "current v0.4.0\nvariant "+tc.variant+"\n", 0644)
			for _, target := range []string{"v0.4.0", "v0.6.0", "https://other.invalid/release"} {
				require.ErrorIs(t, m.MigrateToPackage(target), ErrTarget, "migration accepted a stale or untrusted target %q", target)
			}
			for _, name := range []string{"migration-in-progress", "package-install-in-progress"} {
				marker := filepath.Join(filepath.Dir(m.metadata), name)
				require.NoError(t, os.Symlink(marker+".missing", marker))
				require.ErrorIs(t, m.MigrateToPackage("v0.5.0"), ErrBusy, "migration accepted despite %s", name)
				err := m.WithoutInstall(func() error {
					require.FailNowf(t, "maintenance ran unexpectedly", "maintenance ran despite %s", name)
					return nil
				})
				require.ErrorIs(t, err, ErrBusy, "maintenance should be blocked by %s", name)
				require.NoError(t, os.Remove(marker))
			}

			require.NoError(t, m.MigrateToPackage("v0.5.0"))
			awaitWorkerResult(t, m, "success", "v0.5.0")
			args, err = os.ReadFile(filepath.Join(root, "migration-arguments"))
			require.NoError(t, err)
			require.Equal(t, want, string(args), "package installer arguments")
			saved, err := os.ReadFile(config)
			require.NoError(t, err, "detached launch changed the retained configuration")
			require.Equal(t, cfg, string(saved), "detached launch changed the retained configuration")
		})
	}
}

func entwareTree(t *testing.T) (root, exe, config string) {
	t.Helper()
	root = t.TempDir()
	exe = filepath.Join(root, "bin/keenproxy")
	config = filepath.Join(root, "etc/keenproxy/config.yaml")
	service := filepath.Join(root, "etc/init.d/S99keenproxy")
	require.NoError(t, os.MkdirAll(filepath.Dir(exe), 0755))
	require.NoError(t, os.MkdirAll(filepath.Dir(service), 0755))
	writeTreeFile(t, exe, "", 0755)
	writeTreeFile(t, service, "", 0755)
	resolved, err := filepath.EvalSymlinks(exe)
	require.NoError(t, err)
	return root, resolved, config
}

func openWrtTree(t *testing.T) (root, exe, config string) {
	t.Helper()
	root = t.TempDir()
	exe = filepath.Join(root, "usr/bin/keenproxy")
	config = filepath.Join(root, "etc/keenproxy/config.yaml")
	for _, dir := range []string{
		filepath.Dir(exe), filepath.Dir(config), filepath.Join(root, "etc/init.d"),
		filepath.Join(root, "sbin"), filepath.Join(root, "bin"),
	} {
		require.NoError(t, os.MkdirAll(dir, 0755))
	}
	writeTreeFile(t, exe, "", 0755)
	writeTreeFile(t, filepath.Join(root, "etc/init.d/keenproxy"), "#!/bin/sh /etc/rc.common\n# KeenProxy OpenWrt service\nUSE_PROCD=1\n", 0755)
	writeTreeFile(t, filepath.Join(root, "etc/openwrt_release"), "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='23.05.5'\n", 0644)
	writeTreeFile(t, filepath.Join(root, "sbin/procd"), "", 0755)
	writeTreeFile(t, filepath.Join(root, "etc/rc.common"), "#!/bin/sh\n", 0755)
	resolved, err := filepath.EvalSymlinks(exe)
	require.NoError(t, err)
	return root, resolved, config
}

func writeTreeFile(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(body), mode))
}

func writeReadyEntwarePrereqs(t *testing.T, prefix string) {
	t.Helper()
	writePrereqFile(t, filepath.Join(prefix, "etc/opkg.conf"), "src/gz entware http://bin.entware.net/aarch64-k3.10\ndest root /\n", 0644)
	writePrereqFile(t, filepath.Join(prefix, "bin/openssl"), "#!/bin/sh\nexit 0\n", 0755)
	writePrereqFile(t, filepath.Join(prefix, "bin/wget"), "#!/bin/sh\necho '+https'\n", 0755)
	writePrereqFile(t, filepath.Join(prefix, "etc/ssl/certs/ca-certificates.crt"), "CERT\n", 0644)
	writePrereqFile(t, filepath.Join(prefix, "bin/curl"), "#!/bin/sh\nexit 0\n", 0755)
	writePrereqFile(t, filepath.Join(prefix, "bin/flock"), "#!/bin/sh\nexit 0\n", 0755)
}

func replaceWithSymlink(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	other := path + ".foreign"
	writeTreeFile(t, other, body, mode)
	require.NoError(t, os.Remove(path))
	require.NoError(t, os.Symlink(other, path))
}

func TestJobOrdinaryState(t *testing.T) {
	t.Run("missing_record", func(t *testing.T) {
		m := &Manager{dir: t.TempDir()}
		require.Nil(t, m.job(), "job without a record")
	})
	for _, tc := range []struct {
		name, record string
		want         Job
	}{
		{"terminal_success", "success v0.6.1\n", Job{State: "success", Target: "v0.6.1"}},
		{"terminal_failure", "failed v0.7.2\n", Job{State: "failed", Target: "v0.7.2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &Manager{dir: t.TempDir()}
			writeTreeFile(t, filepath.Join(m.dir, "job"), tc.record, 0600)
			got := m.job()
			require.NotNil(t, got)
			require.Equal(t, tc.want, *got)
		})
	}
	t.Run("running_lock_lifecycle", func(t *testing.T) {
		m := &Manager{dir: t.TempDir()}
		path := filepath.Join(m.dir, "job")
		const record = "running v0.8.3\n"
		writeTreeFile(t, path, record, 0600)
		lock, err := os.OpenFile(filepath.Join(m.dir, "job.lock"), os.O_CREATE|os.O_RDWR, 0600)
		require.NoError(t, err)
		t.Cleanup(func() { _ = lock.Close() })
		require.NoError(t, unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB))
		got := m.job()
		require.NotNil(t, got, "job with worker lock")
		require.Equal(t, Job{State: "running", Target: "v0.8.3"}, *got, "job with worker lock")
		require.NoError(t, lock.Close())
		got = m.job()
		require.NotNil(t, got, "job without worker lock")
		require.Equal(t, Job{State: "failed", Target: "v0.8.3"}, *got, "job without worker lock")
		raw, err := os.ReadFile(path)
		require.NoError(t, err, "stored job")
		require.Equal(t, record, string(raw), "stored job")
	})
}

func TestOpenWrtFirmwareOrdinaryQuotedVersions(t *testing.T) {
	for _, tc := range []struct {
		name, release, series string
	}{
		{"exact_series", "DISTRIB_RELEASE='24.10'\n", "24.10"},
		{"double_quoted_patch", "DISTRIB_RELEASE=\"25.12.3\"\n", "25.12"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "fixture-release")
			writeTreeFile(t, path, tc.release, 0600)
			require.True(t, openWrtFirmware(path, tc.series), "release %q did not match series %q", tc.release, tc.series)
		})
	}
}

func TestUpdateConstructorExecutableFileOrdinaryRejections(t *testing.T) {
	dir := t.TempDir()
	t.Run("missing", func(t *testing.T) {
		require.False(t, executableFile(filepath.Join(dir, "absent")), "accepted a missing executable")
	})
	t.Run("directory", func(t *testing.T) {
		require.False(t, executableFile(dir), "accepted a directory as an executable file")
	})
}

func TestUpdateConstructorMigrationControllerRequiresBothMarkers(t *testing.T) {
	const marker = "# KeenProxy Entware service"
	const lock = "# KEENPROXY_SERVICE_LOCK_TOKEN"
	for _, tt := range []struct {
		name string
		body string
		want bool
	}{
		{"marker_only", marker + "\n", false},
		{"token_only", lock + "\n", false},
		{"both", marker + "\n" + lock + "\n", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root, _, _ := entwareTree(t)
			path := filepath.Join(root, "etc/init.d/S99keenproxy")
			// Replace only the contents of the existing inert fixture.
			writeTreeFile(t, path, tt.body, 0)
			require.Equal(t, tt.want, migrationController(path, marker), "migrationController")
		})
	}
}

func TestUpdateConstructorEntwareArchitectureGate(t *testing.T) {
	t.Run("mapped_arm", func(t *testing.T) {
		root, exe, config := entwareTree(t)
		got := newEntware(root, exe, config, "arm", slog.Default())
		require.NotNil(t, got, "rejected a managed Entware installation on a supported architecture")
		require.Equal(t, "armv5", got.arch)
		require.Equal(t, filepath.Join(root, "share/keenproxy/release"), got.metadata)
		require.Equal(t, filepath.Join(root, "bin/sh"), got.shell)
	})
	t.Run("state_blocked", func(t *testing.T) {
		root, exe, config := entwareTree(t)
		// A regular ancestor blocks mkdir without relying on permissions.
		writeTreeFile(t, filepath.Join(root, "var"), "", 0600)
		var output bytes.Buffer
		log := slog.New(slog.NewJSONHandler(&output, nil))
		require.Nil(t, newEntware(root, exe, config, "arm", log), "exposed an Entware updater without a usable state directory")

		// The early architecture and managed-path gates do not log this warning.
		var warning struct {
			Level string `json:"level"`
			Msg   string `json:"msg"`
			Err   string `json:"err"`
		}
		require.NoError(t, json.Unmarshal(output.Bytes(), &warning), "expected a state preparation warning, got %q", output.String())
		require.Equal(t, slog.LevelWarn.String(), warning.Level, "state preparation warning: %+v", warning)
		require.Equal(t, "could not prepare update state", warning.Msg, "state preparation warning: %+v", warning)
		require.NotEmpty(t, warning.Err, "state preparation warning: %+v", warning)
	})
	t.Run("unknown_arch", func(t *testing.T) {
		root, exe, config := entwareTree(t)
		require.Nil(t, newEntware(root, exe, config, "riscv64", slog.Default()), "exposed an Entware updater on an unsupported architecture")
		_, err := os.Stat(filepath.Join(root, "var/lib/keenproxy/updates"))
		require.ErrorIs(t, err, os.ErrNotExist, "unsupported architecture did not leave update state absent")
	})
}

func TestIter29UpdateLayoutInputRoundTrip(t *testing.T) {
	dir := t.TempDir()
	const want = "first fixture line\nsecond fixture line\n"
	f, err := installerInput(dir, []byte(want))
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, f.Close())
	})
	entries, err := os.ReadDir(dir)
	require.NoError(t, err, "input directory")
	require.Empty(t, entries, "want no retained entry")
	raw, err := io.ReadAll(f)
	require.NoError(t, err, "input")
	require.Equal(t, want, string(raw), "want complete bytes")
}

func TestIter29UpdateLayoutMaintenanceReservation(t *testing.T) {
	callbackErr := errors.New("fixture maintenance error")
	t.Run("nil_manager", func(t *testing.T) {
		var m *Manager
		calls := 0
		err := m.WithoutInstall(func() error {
			calls++
			return callbackErr
		})
		require.ErrorIs(t, err, callbackErr, "nil manager want callback error")
		require.Equal(t, 1, calls, "nil manager want one call")
	})
	t.Run("reservation_releases_on_error", func(t *testing.T) {
		m := &Manager{dir: t.TempDir()}
		f, err := os.OpenFile(filepath.Join(m.dir, "job.lock"), os.O_CREATE|os.O_RDWR, 0600)
		require.NoError(t, err)
		defer f.Close()
		calls := 0
		err = m.WithoutInstall(func() error {
			calls++
			require.NoError(t, unix.Flock(int(f.Fd()), unix.LOCK_SH|unix.LOCK_NB), "shared lock during callback")
			require.NoError(t, unix.Flock(int(f.Fd()), unix.LOCK_UN), "release independent shared lock")
			assert.ErrorIs(t, unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB), unix.EWOULDBLOCK, "exclusive lock during callback want contention")
			return callbackErr
		})
		require.ErrorIs(t, err, callbackErr, "maintenance want callback error")
		require.Equal(t, 1, calls, "maintenance want one call")
		require.NoError(t, unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB), "exclusive lock after callback")
		err = m.WithoutInstall(func() error {
			assert.Fail(t, "maintenance ran while the exclusive lock was held")
			return nil
		})
		require.ErrorIs(t, err, ErrBusy, "maintenance with an exclusive lock")
	})
	t.Run("pending_transaction_marker", func(t *testing.T) {
		dir := t.TempDir()
		m := &Manager{dir: dir, metadata: filepath.Join(dir, "release")}
		writeTreeFile(t, filepath.Join(dir, "package-install-in-progress"), "", 0600)
		err := m.WithoutInstall(func() error {
			assert.Fail(t, "maintenance ran despite the synthetic transaction marker")
			return nil
		})
		require.ErrorIs(t, err, ErrBusy, "maintenance with a transaction marker")
		f, err := os.OpenFile(filepath.Join(dir, "job.lock"), os.O_RDWR, 0)
		require.NoError(t, err, "open existing job.lock after marker rejection")
		lockErr := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		assert.NoError(t, f.Close(), "close independent lock probe")
		require.NoError(t, lockErr, "exclusive lock after marker rejection")
	})
	t.Run("missing_state_directory", func(t *testing.T) {
		m := &Manager{dir: filepath.Join(t.TempDir(), "missing-state")}
		err := m.WithoutInstall(func() error {
			assert.Fail(t, "maintenance ran without acquiring a reservation")
			return nil
		})
		require.ErrorIs(t, err, os.ErrNotExist, "maintenance without a state directory")
	})
}

func TestWorkerEnvOrdinaryInputs(t *testing.T) {
	base := []string{
		"LANG=C",
		"KEENPROXY_PLATFORM=entware",
		"PATH=/fixture/bin",
		"KEENPROXY_PREFIX=/fixture/previous",
	}
	for _, tc := range []struct {
		name, platform, prefix string
		want                   []string
	}{
		{
			name: "replace", platform: "openwrt", prefix: "/fixture/native",
			want: []string{"LANG=C", "PATH=/fixture/bin", "KEENPROXY_PLATFORM=openwrt", "KEENPROXY_PREFIX=/fixture/native"},
		},
		{
			name: "omit_platform", prefix: "/fixture/managed",
			want: []string{"LANG=C", "PATH=/fixture/bin", "KEENPROXY_PREFIX=/fixture/managed"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, workerEnv(base, tc.platform, tc.prefix), "workerEnv")
		})
	}
}

func TestInstallerLog(t *testing.T) {
	t.Run("nil manager and empty dir", func(t *testing.T) {
		var nilMgr *Manager
		got, err := nilMgr.InstallerLog()
		require.NoError(t, err)
		require.Equal(t, InstallerLog{}, got)

		emptyMgr := &Manager{}
		got, err = emptyMgr.InstallerLog()
		require.NoError(t, err)
		require.Equal(t, InstallerLog{}, got)
	})

	t.Run("missing file returns unavailable without error", func(t *testing.T) {
		dir := t.TempDir()
		m := &Manager{dir: dir}
		got, err := m.InstallerLog()
		require.NoError(t, err)
		require.Equal(t, InstallerLog{Available: false, Content: ""}, got)
	})

	t.Run("normal file returns full content", func(t *testing.T) {
		dir := t.TempDir()
		m := &Manager{dir: dir}
		want := "starting install\nverifying checksum\ndone\n"
		require.NoError(t, os.WriteFile(filepath.Join(dir, "installer.log"), []byte(want), 0600))

		got, err := m.InstallerLog()
		require.NoError(t, err)
		require.True(t, got.Available)
		require.False(t, got.Truncated)
		require.Equal(t, want, got.Content)
	})

	t.Run("oversized file returns newline-aligned tail", func(t *testing.T) {
		dir := t.TempDir()
		m := &Manager{dir: dir}

		var b strings.Builder
		for i := 0; i < 2000; i++ {
			fmt.Fprintf(&b, "line-%04d: padding-payload-to-exceed-sixty-four-kibibytes\n", i)
		}
		require.Greater(t, b.Len(), maxInstallerLogBytes)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "installer.log"), []byte(b.String()), 0600))

		got, err := m.InstallerLog()
		require.NoError(t, err)
		require.True(t, got.Available)
		require.True(t, got.Truncated)
		require.LessOrEqual(t, len(got.Content), maxInstallerLogBytes)
		require.True(t, strings.HasPrefix(got.Content, "line-"), "expected newline-aligned start, got prefix %q", got.Content[:min(len(got.Content), 32)])
		require.True(t, strings.HasSuffix(got.Content, "line-1999: padding-payload-to-exceed-sixty-four-kibibytes\n"))
		require.NotContains(t, got.Content, "line-0000:")
	})

	t.Run("oversized single line with trailing newline preserves tail", func(t *testing.T) {
		dir := t.TempDir()
		m := &Manager{dir: dir}
		payload := strings.Repeat("a", maxInstallerLogBytes+1024) + "\n"
		require.NoError(t, os.WriteFile(filepath.Join(dir, "installer.log"), []byte(payload), 0600))

		got, err := m.InstallerLog()
		require.NoError(t, err)
		require.True(t, got.Available)
		require.True(t, got.Truncated)
		require.NotEmpty(t, got.Content)
		require.LessOrEqual(t, len(got.Content), maxInstallerLogBytes)
		require.True(t, strings.HasSuffix(got.Content, "a\n"))
	})

	t.Run("oversized single line without trailing newline preserves tail", func(t *testing.T) {
		dir := t.TempDir()
		m := &Manager{dir: dir}
		payload := strings.Repeat("b", maxInstallerLogBytes+1024)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "installer.log"), []byte(payload), 0600))

		got, err := m.InstallerLog()
		require.NoError(t, err)
		require.True(t, got.Available)
		require.True(t, got.Truncated)
		require.NotEmpty(t, got.Content)
		require.Equal(t, maxInstallerLogBytes, len(got.Content))
	})

	t.Run("symlink is rejected", func(t *testing.T) {
		dir := t.TempDir()
		m := &Manager{dir: dir}
		target := filepath.Join(dir, "secret.txt")
		require.NoError(t, os.WriteFile(target, []byte("secret\n"), 0600))
		require.NoError(t, os.Symlink(target, filepath.Join(dir, "installer.log")))

		_, err := m.InstallerLog()
		require.Error(t, err)
	})

	t.Run("non-regular file is rejected", func(t *testing.T) {
		dir := t.TempDir()
		m := &Manager{dir: dir}
		require.NoError(t, os.Mkdir(filepath.Join(dir, "installer.log"), 0700))

		_, err := m.InstallerLog()
		require.Error(t, err)
	})

	t.Run("sanitizes CRLF lone CR control chars and invalid UTF-8", func(t *testing.T) {
		dir := t.TempDir()
		m := &Manager{dir: dir}
		raw := []byte("step 1\r\nprogress 50%\rprogress 100%\n\tindented\x00\x07\x1b[31mred\x7f\xff\xfe\n")
		require.NoError(t, os.WriteFile(filepath.Join(dir, "installer.log"), raw, 0600))

		got, err := m.InstallerLog()
		require.NoError(t, err)
		require.True(t, got.Available)
		require.False(t, got.Truncated)
		require.True(t, utf8.ValidString(got.Content))
		require.NotContains(t, got.Content, "\r")
		require.NotContains(t, got.Content, "\x00")
		require.NotContains(t, got.Content, "\x07")
		require.NotContains(t, got.Content, "\x1b")
		require.NotContains(t, got.Content, "\x7f")
		require.Equal(t, "step 1\nprogress 50%\nprogress 100%\n\tindented[31mred\uFFFD\n", got.Content)
	})
}

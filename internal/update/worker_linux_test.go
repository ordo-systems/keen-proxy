//go:build linux

package update

import (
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

	"github.com/ordo-systems/keen-proxy/tools"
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
				if err != nil {
					t.Fatal(err)
				}
				defer lock.Close()
			}
			status := m.Status()
			if status.Available != (tc.blocked == nil) || status.PackageManaged != tc.managed || status.PackageMigrationAvailable {
				t.Fatalf("wrong update availability: %+v", status)
			}
			if tc.wantJob == "" {
				if status.Job != nil {
					t.Fatalf("unexpected job: %+v", status.Job)
				}
			} else if status.Job == nil || *status.Job != (Job{State: tc.wantJob, Target: "v0.5.0"}) {
				t.Fatalf("got job %+v, want %s v0.5.0", status.Job, tc.wantJob)
			}
			wire, err := json.Marshal(status)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(wire, &fields); err != nil {
				t.Fatal(err)
			}
			field, present := fields["package_transaction_pending"]
			if present != tc.pending || (present && string(field) != "true") {
				t.Errorf("want package_transaction_pending true=%t (omitted otherwise), got %s", tc.pending, wire)
			}
			if strings.Contains(string(wire), privateDetail) || (tc.marker != "" && strings.Contains(string(wire), tc.marker)) {
				t.Errorf("update status leaked installer details: %s", wire)
			}
			if tc.blocked != nil {
				if err := m.SetPreferences(Preferences{Time: "08:00"}); !errors.Is(err, tc.blocked) {
					t.Errorf("schedule change got %v, want %v", err, tc.blocked)
				}
			}
		})
	}
}

func TestEntwareUpdaterRequiresSupportedManagedPaths(t *testing.T) {
	root := t.TempDir()
	exe := filepath.Join(root, "bin/keenproxy")
	config := filepath.Join(root, "etc/keenproxy/config.yaml")
	service := filepath.Join(root, "etc/init.d/S99keenproxy")
	if err := os.MkdirAll(filepath.Dir(service), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(exe), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, nil, 0700); err != nil {
		t.Fatal(err)
	}
	if NewManaged(config, slog.Default()) != nil {
		t.Fatal("unmanaged binary exposed the Entware updater")
	}
	if newEntware(root, exe, config, "arm64", slog.Default()) != nil {
		t.Fatal("unmanaged installation exposed the updater")
	}
	if err := os.WriteFile(service, nil, 0700); err != nil {
		t.Fatal(err)
	}
	if newEntware(root, exe, config, "amd64", slog.Default()) == nil {
		t.Fatal("amd64 managed installation was rejected")
	}
	if newEntware(root, exe, config, "riscv64", slog.Default()) != nil {
		t.Fatal("unsupported architecture exposed the updater")
	}
	m := newEntware(root, exe, config, "mipsle", slog.Default())
	if m == nil || m.Status().Available {
		t.Fatal("managed updater should wait for a release record")
	}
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
	if err := m.startWorker(current, target, script, false); err != nil {
		t.Fatal(err)
	}
	restarted := &Manager{dir: m.dir}
	if job := restarted.job(); job == nil || job.State != "running" {
		t.Fatalf("restarted API lost the active job: %+v", job)
	}
	if err := m.startWorker(current, target, script, false); !errors.Is(err, ErrBusy) {
		t.Fatalf("second install should be blocked, got %v", err)
	}
	if err := restarted.WithoutInstall(func() error {
		t.Error("maintenance action ran concurrently with detached installer")
		return nil
	}); !errors.Is(err, ErrBusy) {
		t.Fatalf("maintenance action should be blocked, got %v", err)
	}
	if err := os.WriteFile(gate, nil, 0600); err != nil {
		t.Fatal(err)
	}
	awaitWorkerResult(t, restarted, "success", "v0.4.0")

	if err := m.startWorker(current, releaseIdentity{tag: "v0.5.0", variant: "lite"}, []byte("exit 1\n"), false); err != nil {
		t.Fatal(err)
	}
	awaitWorkerResult(t, restarted, "failed", "v0.5.0")
}

func TestMaintenanceReservationExcludesWorkerAndReleasesOnError(t *testing.T) {
	m := &Manager{dir: t.TempDir(), shell: "/bin/sh"}
	current := installState{Current: "v0.3.0", Variant: "lite"}
	target := releaseIdentity{tag: "v0.4.0", variant: "lite"}
	failed := errors.New("maintenance failed")
	if err := os.WriteFile(filepath.Join(m.dir, "job"), []byte("running v0.4.0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := m.WithoutInstall(func() error {
		if job := m.job(); job == nil || job.State != "failed" {
			t.Errorf("interrupted update appeared active while maintenance held the lock: %+v", job)
		}
		if err := m.startWorker(current, target, []byte("exit 0\n"), false); !errors.Is(err, ErrBusy) {
			t.Errorf("installer should be blocked during maintenance, got %v", err)
		}
		return failed
	}); !errors.Is(err, failed) {
		t.Fatalf("expected maintenance error, got %v", err)
	}
	if err := m.startWorker(current, target, []byte("exit 0\n"), false); err != nil {
		t.Fatalf("maintenance reservation leaked: %v", err)
	}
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
	t.Fatalf("worker result = %+v, want %s for %s; installer log: %s", m.job(), want, target, log)
}

func TestEntwareWorkerReplacesInheritedNativeEnvironment(t *testing.T) {
	t.Setenv("KEENPROXY_PLATFORM", "openwrt")
	t.Setenv("KEENPROXY_PREFIX", "/")
	root, exe, config := entwareTree(t)
	if err := os.Symlink("/bin/sh", filepath.Join(root, "bin/sh")); err != nil {
		t.Fatal(err)
	}
	m := newEntware(root, exe, config, "arm64", slog.Default())
	if m == nil || m.platform != "entware" || m.prefix != root ||
		m.dir != filepath.Join(root, "var/lib/keenproxy/updates") ||
		m.shell != filepath.Join(root, "bin/sh") {
		t.Fatalf("Entware manager did not keep its own platform and paths: %+v", m)
	}
	// Bake the output path so a wrong inherited prefix cannot write to /.
	seen := filepath.Join(m.dir, "seen-env")
	script := []byte(fmt.Sprintf("printf '%%s %%s\\n' \"$KEENPROXY_PLATFORM\" \"$KEENPROXY_PREFIX\" > '%s'\n", seen))
	if err := m.startWorker(installState{Current: "v0.3.0", Variant: "full"}, releaseIdentity{tag: "v0.4.0", variant: "full"}, script, false); err != nil {
		t.Fatal(err)
	}
	awaitWorkerResult(t, m, "success", "v0.4.0")
	body, err := os.ReadFile(seen)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(body); got != "entware "+root+"\n" {
		t.Fatalf("worker environment = %q, want entware prefix %s", got, root)
	}
}

func TestMappedArchitectureSelectsPublishedAsset(t *testing.T) {
	root, exe, config := entwareTree(t)
	m := newEntware(root, exe, config, "arm", slog.Default())
	if m == nil || m.arch != "armv5" {
		t.Fatalf("Go arm was not published as armv5: %+v", m)
	}
	if err := os.MkdirAll(filepath.Dir(m.metadata), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.metadata, []byte("current v0.4.0\nvariant full\n"), 0600); err != nil {
		t.Fatal(err)
	}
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
	if m.Status().Latest != "" || !m.Status().CheckFailed {
		t.Fatalf("Go arm asset was accepted: %+v", m.Status())
	}
	serve("keenproxy-linux-armv5", "S99keenproxy", "install.sh", "SHA256SUMS")
	m.Check(context.Background(), true)
	if status := m.Status(); status.Latest != "v0.5.0" || status.CheckFailed {
		t.Fatalf("published armv5 release was not advertised: %+v", status)
	}

	nativeRoot, nativeExe, nativeConfig := openWrtTree(t)
	native := newOpenWrt(nativeRoot, nativeExe, nativeConfig, "mips", slog.Default())
	if native == nil || native.arch != "mipsbe" || native.platform != "openwrt" {
		t.Fatalf("Go mips was not published as mipsbe: %+v", native)
	}
	if err := os.WriteFile(native.metadata, []byte("current v0.4.0\nvariant lite\n"), 0600); err != nil {
		t.Fatal(err)
	}
	native.client = &http.Client{Transport: releaseTransport(func(*http.Request) (*http.Response, error) {
		body := releaseAssetBody("v0.5.0", "keenproxy-lite-linux-mips", "SHA256SUMS", "keenproxy.openwrt")
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	native.Check(context.Background(), true)
	if native.Status().Latest != "" {
		t.Fatal("Go mips asset was accepted instead of mipsbe")
	}
	native.checked = time.Time{}
	native.client = &http.Client{Transport: releaseTransport(func(*http.Request) (*http.Response, error) {
		body := releaseAssetBody("v0.5.0", "keenproxy-lite-linux-mipsbe", "SHA256SUMS", "keenproxy.openwrt")
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	native.Check(context.Background(), true)
	if status := native.Status(); status.Latest != "v0.5.0" || status.CheckFailed {
		t.Fatalf("published mipsbe release was not advertised: %+v", status)
	}
}

func TestOpenWrtUpdaterRequiresOwnedPaths(t *testing.T) {
	root, exe, config := openWrtTree(t)
	m := newOpenWrt(root, exe, config, "amd64", slog.Default())
	if m == nil || m.platform != "openwrt" || m.arch != "amd64" || m.prefix != root ||
		m.dir != filepath.Join(root, "usr/share/keenproxy/updates") ||
		m.metadata != filepath.Join(root, "usr/share/keenproxy/release") ||
		m.shell != filepath.Join(root, "bin/sh") {
		t.Fatalf("owned native installation was not recognized: %+v", m)
	}
	if _, err := os.Stat(filepath.Join(root, "var/lib/keenproxy/updates")); !os.IsNotExist(err) {
		t.Fatal("native constructor created var/lib updater state")
	}
	for _, arch := range []string{"386", "arm64", "mipsle"} {
		if got := newOpenWrt(root, exe, config, arch, slog.Default()); got == nil || got.arch != arch {
			t.Fatalf("published Go arch %s was rejected: %+v", arch, got)
		}
	}
	if got := newOpenWrt(root, exe, config, "arm", slog.Default()); got == nil || got.arch != "armv5" {
		t.Fatalf("Go arm was not published as armv5: %+v", got)
	}
	if got := newOpenWrt(root, exe, config, "mips", slog.Default()); got == nil || got.arch != "mipsbe" {
		t.Fatalf("Go mips was not published as mipsbe: %+v", got)
	}
	for _, arch := range []string{"armv5", "armv7", "mips64le", "mipsbe", "riscv64"} {
		if newOpenWrt(root, exe, config, arch, slog.Default()) != nil {
			t.Fatalf("unsupported or unmapped architecture %s exposed the native updater", arch)
		}
	}

	reject := func(name string, breakTree func(t *testing.T, root string)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			root, exe, config := openWrtTree(t)
			breakTree(t, root)
			if newOpenWrt(root, exe, config, "arm64", slog.Default()) != nil {
				t.Fatal("unsafe native installation exposed the updater")
			}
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
		if err := os.Chmod(filepath.Join(root, "etc/init.d/keenproxy"), 0644); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("wrong config", func(t *testing.T) {
		root, exe, config := openWrtTree(t)
		if newOpenWrt(root, exe, config+".bak", "arm64", slog.Default()) != nil {
			t.Fatal("unmanaged config exposed the native updater")
		}
	})
	t.Run("wrong executable", func(t *testing.T) {
		root, _, config := openWrtTree(t)
		other := filepath.Join(root, "usr/bin/other")
		writeTreeFile(t, other, "", 0755)
		resolved, err := filepath.EvalSymlinks(other)
		if err != nil {
			t.Fatal(err)
		}
		if newOpenWrt(root, resolved, config, "arm64", slog.Default()) != nil {
			t.Fatal("unmanaged executable exposed the native updater")
		}
	})
	reject("missing openwrt release", func(t *testing.T, root string) {
		if err := os.Remove(filepath.Join(root, "etc/openwrt_release")); err != nil {
			t.Fatal(err)
		}
	})
	reject("openwrt release without id", func(t *testing.T, root string) {
		writeTreeFile(t, filepath.Join(root, "etc/openwrt_release"), "DISTRIB_ID='Keenetic'\n", 0644)
	})
	reject("openwrt release symlink", func(t *testing.T, root string) {
		replaceWithSymlink(t, filepath.Join(root, "etc/openwrt_release"), "DISTRIB_ID='OpenWrt'\n", 0644)
	})
	reject("missing procd", func(t *testing.T, root string) {
		if err := os.Remove(filepath.Join(root, "sbin/procd")); err != nil {
			t.Fatal(err)
		}
	})
	reject("procd not executable", func(t *testing.T, root string) {
		if err := os.Chmod(filepath.Join(root, "sbin/procd"), 0644); err != nil {
			t.Fatal(err)
		}
	})
	reject("procd symlink", func(t *testing.T, root string) {
		replaceWithSymlink(t, filepath.Join(root, "sbin/procd"), "", 0755)
	})
	reject("missing rc.common", func(t *testing.T, root string) {
		if err := os.Remove(filepath.Join(root, "etc/rc.common")); err != nil {
			t.Fatal(err)
		}
	})
	reject("rc.common not executable", func(t *testing.T, root string) {
		if err := os.Chmod(filepath.Join(root, "etc/rc.common"), 0644); err != nil {
			t.Fatal(err)
		}
	})
	reject("rc.common symlink", func(t *testing.T, root string) {
		replaceWithSymlink(t, filepath.Join(root, "etc/rc.common"), "#!/bin/sh\n", 0644)
	})
}

func TestManagedSelectionPrefersExistingEntware(t *testing.T) {
	entware, entwareExe, entwareConfig := entwareTree(t)
	native, nativeExe, nativeConfig := openWrtTree(t)
	got := newManagedAt(entware, native, entwareExe, entwareConfig, "amd64", slog.Default())
	if got == nil || got.platform != "entware" || got.prefix != entware ||
		got.dir != filepath.Join(entware, "var/lib/keenproxy/updates") {
		t.Fatalf("existing Entware installation was not selected: %+v", got)
	}
	got = newManagedAt(entware, native, nativeExe, nativeConfig, "mips", slog.Default())
	if got == nil || got.platform != "openwrt" || got.prefix != native || got.arch != "mipsbe" ||
		got.dir != filepath.Join(native, "usr/share/keenproxy/updates") {
		t.Fatalf("native installation was not selected: %+v", got)
	}
	if newManagedAt(entware, native, entwareExe, nativeConfig, "arm64", slog.Default()) != nil {
		t.Fatal("mixed Entware executable and native config was accepted")
	}
}

func TestNativeUpdaterLifecyclePersistsJobAndPlatform(t *testing.T) {
	root, exe, config := openWrtTree(t)
	if err := os.Symlink("/bin/sh", filepath.Join(root, "bin/sh")); err != nil {
		t.Fatal(err)
	}
	m := newOpenWrt(root, exe, config, "arm64", slog.Default())
	if m == nil {
		t.Fatal("owned native installation was rejected")
	}
	if m.dir != filepath.Join(root, "usr/share/keenproxy/updates") ||
		m.metadata != filepath.Join(root, "usr/share/keenproxy/release") ||
		m.shell != filepath.Join(root, "bin/sh") {
		t.Fatalf("native persistent paths were not used: %+v", m)
	}
	if _, err := os.Stat(filepath.Join(root, "var/lib/keenproxy/updates")); !os.IsNotExist(err) {
		t.Fatal("native lifecycle used var/lib updater state")
	}
	if err := os.WriteFile(m.metadata, []byte("current v0.3.0\nvariant lite\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := m.SetPreferences(Preferences{Enabled: true, Time: "04:15"}); err != nil {
		t.Fatal(err)
	}
	prefs, err := os.ReadFile(filepath.Join(m.dir, "preferences.json"))
	if err != nil || !strings.Contains(string(prefs), `"time":"04:15"`) {
		t.Fatalf("scheduler preferences were not persisted under usr/share: %v %s", err, prefs)
	}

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
	if err := m.startWorker(current, target, script, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(m.dir, "installer.log")); err != nil {
		t.Fatalf("installer log was not created in the persistent updates directory: %v", err)
	}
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
		t.Fatalf("worker did not publish its environment: %v; log: %s", err, log)
	}
	if got := string(envBody); got != "openwrt "+root+"\n" {
		t.Fatalf("native worker environment = %q, want openwrt prefix %s", got, root)
	}
	restarted := &Manager{dir: m.dir}
	if job := restarted.job(); job == nil || job.State != "running" || job.Target != "v0.4.0" {
		t.Fatalf("restarted API lost the active native job: %+v", job)
	}
	if err := m.startWorker(current, target, script, false); !errors.Is(err, ErrBusy) {
		t.Fatalf("second native install should be blocked, got %v", err)
	}
	if err := os.WriteFile(gate, nil, 0600); err != nil {
		t.Fatal(err)
	}
	awaitWorkerResult(t, restarted, "success", "v0.4.0")
	args, err := os.ReadFile(argsPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(args) != "--version v0.4.0 --expect-current v0.3.0 --expect-variant lite --no-pkg-install\n" {
		t.Fatalf("installer arguments = %q", args)
	}
	if _, err := os.Stat(filepath.Join(root, "var/lib/keenproxy/updates/job")); !os.IsNotExist(err) {
		t.Fatal("native job state was written under var/lib")
	}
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
			if m == nil {
				t.Fatal("standard install was not recognized")
			}
			for _, dir := range []string{filepath.Dir(config), filepath.Dir(m.metadata), filepath.Dir(filepath.Join(root, tc.managerPath))} {
				if err := os.MkdirAll(dir, 0755); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink("/bin/sh", m.shell); err != nil {
				t.Fatal(err)
			}
			writeTreeFile(t, m.metadata, "current v0.4.0\nvariant "+tc.variant+"\n", 0644)
			if err := m.MigrateToPackage("v0.5.0"); !errors.Is(err, ErrTarget) {
				t.Fatalf("migration accepted an unchecked target: %v", err)
			}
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
				if got := m.Status(); got.Latest != "v0.5.0" || got.PackageMigrationAvailable {
					t.Fatalf("unsupported package handoff should not disable bootstrap updates or offer migration: %+v", got)
				}
				if err := m.MigrateToPackage("v0.5.0"); !errors.Is(err, ErrMigrationUnavailable) {
					t.Fatalf("migration accepted without eligible assets or local prerequisites: %v", err)
				}
				before := bootstrapStarts
				if err := m.Start("v0.5.0", false); !errors.Is(err, ErrMigrationUnavailable) {
					t.Fatalf("default update fell back to raw without eligible migration: %v", err)
				}
				if bootstrapStarts != before {
					t.Fatal("default update launched raw bootstrap without eligible migration")
				}
			}
			const cfg = "mode: redirect\n"
			writeTreeFile(t, config, cfg, 0600)
			checkRelease("package-install.sh", tc.signingAsset)
			assertUnavailable() // No local package manager.
			writeTreeFile(t, filepath.Join(root, tc.managerPath), "", 0755)
			if tc.platform == "openwrt" {
				assertUnavailable() // Native OpenWrt 23.05 cannot migrate.
				firmware := "24.10.5"
				if tc.managerPath != "bin/opkg" {
					firmware = "25.12.0"
				}
				writeTreeFile(t, filepath.Join(root, "etc/openwrt_release"), "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='"+firmware+"'\n", 0644)
			}
			wrongKey := "keenproxy.pub"
			if tc.signingAsset == wrongKey {
				wrongKey = "keenproxy.pem"
			}
			checkRelease("package-install.sh", wrongKey)
			assertUnavailable()
			checkRelease(tc.signingAsset)
			assertUnavailable()
			checkRelease("package-install.sh", tc.signingAsset)
			if err := os.Remove(config); err != nil {
				t.Fatal(err)
			}
			assertUnavailable()
			writeTreeFile(t, config+".elsewhere", cfg, 0600)
			if err := os.Symlink(config+".elsewhere", config); err != nil {
				t.Fatal(err)
			}
			assertUnavailable()
			if err := os.Remove(config); err != nil {
				t.Fatal(err)
			}
			writeTreeFile(t, config, cfg, 0600)
			if tc.managerPath == "sbin/apk" {
				// Neither the executable nor its parent may redirect the fallback.
				path := filepath.Join(root, tc.managerPath)
				replaceWithSymlink(t, path, "", 0755)
				assertUnavailable()
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				writeTreeFile(t, path, "", 0755)
				dir := filepath.Dir(path)
				if err := os.Rename(dir, dir+".foreign"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(dir+".foreign", dir); err != nil {
					t.Fatal(err)
				}
				assertUnavailable()
				if err := os.Remove(dir); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(dir+".foreign", dir); err != nil {
					t.Fatal(err)
				}
			}
			if got := m.Status(); !got.PackageMigrationAvailable {
				t.Fatalf("not offering checked, eligible package migration: %+v", got)
			}
			if err := m.SetPreferences(Preferences{Enabled: true, Time: "04:30", MigrateToPackage: preferenceBool(false)}); err != nil {
				t.Fatal(err)
			}
			if got := m.Status(); !got.PackageMigrationAvailable || got.Preferences.MigrateToPackage == nil ||
				*got.Preferences.MigrateToPackage {
				t.Fatalf("saved opt-out changed eligibility or preference: %+v", got)
			}
			if err := m.Start("v0.5.0", false); err != nil {
				t.Fatal(err)
			}
			now := time.Date(2026, 12, 14, 4, 30, 0, 0, time.Local)
			m.scheduled(context.Background(), func() time.Time { return now })
			if bootstrapStarts != 2 {
				t.Fatalf("raw opt-out did not keep regular and scheduled updates raw: %d", bootstrapStarts)
			}
			if err := m.SetPreferences(Preferences{Enabled: true, Time: "04:31", MigrateToPackage: preferenceBool(true)}); err != nil {
				t.Fatal(err)
			}
			if err := m.Start("v0.5.0", false); err != nil {
				t.Fatal(err)
			}
			awaitWorkerResult(t, m, "success", "v0.5.0")
			args, err := os.ReadFile(filepath.Join(root, "migration-arguments"))
			if err != nil {
				t.Fatal(err)
			}
			want := tc.platform + "\n--migrate\n--version\nv0.5.0\n--expect-current\nv0.4.0\n--expect-variant\n" + tc.variant + "\n"
			if tc.variant == "lite" {
				want += "--lite\n"
			}
			if string(args) != want {
				t.Fatalf("default saved migration arguments = %q, want %q", args, want)
			}
			writeTreeFile(t, m.metadata, "current v0.4.0\nvariant other\n", 0644)
			if err := m.MigrateToPackage("v0.5.0"); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("migration accepted an unsupported installed variant: %v", err)
			}
			otherVariant := "full"
			if otherVariant == tc.variant {
				otherVariant = "lite"
			}
			writeTreeFile(t, m.metadata, "current v0.4.0\nvariant "+otherVariant+"\n", 0644)
			if err := m.MigrateToPackage("v0.5.0"); !errors.Is(err, ErrTarget) {
				t.Fatalf("migration accepted a release checked for a different variant: %v", err)
			}
			writeTreeFile(t, m.metadata, "current v0.4.0\nvariant "+tc.variant+"\n", 0644)
			for _, target := range []string{"v0.4.0", "v0.6.0", "https://other.invalid/release"} {
				if err := m.MigrateToPackage(target); !errors.Is(err, ErrTarget) {
					t.Fatalf("migration accepted a stale or untrusted target %q: %v", target, err)
				}
			}
			for _, name := range []string{"migration-in-progress", "package-install-in-progress"} {
				marker := filepath.Join(filepath.Dir(m.metadata), name)
				if err := os.Symlink(marker+".missing", marker); err != nil {
					t.Fatal(err)
				}
				if err := m.MigrateToPackage("v0.5.0"); !errors.Is(err, ErrBusy) {
					t.Fatalf("migration accepted despite %s: %v", name, err)
				}
				if err := m.WithoutInstall(func() error {
					t.Fatalf("maintenance ran despite %s", name)
					return nil
				}); !errors.Is(err, ErrBusy) {
					t.Fatalf("maintenance should be blocked by %s: %v", name, err)
				}
				if err := os.Remove(marker); err != nil {
					t.Fatal(err)
				}
			}

			if err := m.MigrateToPackage("v0.5.0"); err != nil {
				t.Fatal(err)
			}
			awaitWorkerResult(t, m, "success", "v0.5.0")
			args, err = os.ReadFile(filepath.Join(root, "migration-arguments"))
			if err != nil {
				t.Fatal(err)
			}
			if string(args) != want {
				t.Fatalf("package installer arguments = %q, want %q", args, want)
			}
			if saved, err := os.ReadFile(config); err != nil || string(saved) != cfg {
				t.Fatalf("detached launch changed the retained configuration: %q, %v", saved, err)
			}
		})
	}
}

func entwareTree(t *testing.T) (root, exe, config string) {
	t.Helper()
	root = t.TempDir()
	exe = filepath.Join(root, "bin/keenproxy")
	config = filepath.Join(root, "etc/keenproxy/config.yaml")
	service := filepath.Join(root, "etc/init.d/S99keenproxy")
	if err := os.MkdirAll(filepath.Dir(exe), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(service), 0755); err != nil {
		t.Fatal(err)
	}
	writeTreeFile(t, exe, "", 0755)
	writeTreeFile(t, service, "", 0755)
	resolved, err := filepath.EvalSymlinks(exe)
	if err != nil {
		t.Fatal(err)
	}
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
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	writeTreeFile(t, exe, "", 0755)
	writeTreeFile(t, filepath.Join(root, "etc/init.d/keenproxy"), "#!/bin/sh /etc/rc.common\n# KeenProxy OpenWrt service\nUSE_PROCD=1\n", 0755)
	writeTreeFile(t, filepath.Join(root, "etc/openwrt_release"), "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='23.05.5'\n", 0644)
	writeTreeFile(t, filepath.Join(root, "sbin/procd"), "", 0755)
	writeTreeFile(t, filepath.Join(root, "etc/rc.common"), "#!/bin/sh\n", 0755)
	resolved, err := filepath.EvalSymlinks(exe)
	if err != nil {
		t.Fatal(err)
	}
	return root, resolved, config
}

func writeTreeFile(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
}

func replaceWithSymlink(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	other := path + ".foreign"
	writeTreeFile(t, other, body, mode)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, path); err != nil {
		t.Fatal(err)
	}
}

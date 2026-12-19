//go:build linux

package update

import (
	"context"
	"encoding/json"
	"errors"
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

func TestPackageDefaultPostLockRevalidation(t *testing.T) {
	const initialMetadata = "current v0.4.0\nvariant full\n"
	for _, tc := range []struct {
		name          string
		owner         string
		rawOnly       string
		newMetadata   string
		targetTag     string
		targetVariant string
		mode          workerMode
		want          error
	}{
		{name: "raw_owner_appeared", owner: "keenproxy\n", mode: workerRaw, want: ErrPackageManaged},
		{name: "migration_owner_appeared", owner: "keenproxy\n", mode: workerMigratePreferred, want: ErrMigrationUnavailable},
		{name: "explicit_migration_owner_appeared", owner: "keenproxy\n", mode: workerMigrateExplicit, want: ErrMigrationUnavailable},
		{name: "stale_scheduled_migration_respects_saved_opt_out", rawOnly: "1\n", mode: workerMigratePreferred, want: ErrMigrationUnavailable},
		{name: "migration_stale_metadata_tag", newMetadata: "current v0.4.1\nvariant full\n", mode: workerMigratePreferred, want: ErrMigrationUnavailable},
		{name: "migration_stale_metadata_variant", newMetadata: "current v0.4.0\nvariant lite\n", mode: workerMigratePreferred, want: ErrMigrationUnavailable},
		{name: "explicit_migration_stale_metadata", newMetadata: "current v0.4.1\nvariant full\n", mode: workerMigrateExplicit, want: ErrMigrationUnavailable},
		{name: "upgrade_owner_missing", mode: workerUpgrade, want: ErrUnavailable},
		{name: "upgrade_installation_changed", owner: "keenproxy\n", newMetadata: "current v0.4.1\nvariant full\n", mode: workerUpgrade, want: ErrTarget},
		{name: "upgrade_installation_variant_changed", owner: "keenproxy\n", newMetadata: "current v0.4.0\nvariant lite\n", mode: workerUpgrade, want: ErrTarget},
		{name: "upgrade_wrong_target_tag", owner: "keenproxy\n", targetTag: "v0.6.0", mode: workerUpgrade, want: ErrTarget},
		{name: "upgrade_wrong_target_variant", owner: "keenproxy\n", targetVariant: "lite", mode: workerUpgrade, want: ErrTarget},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			metadata := filepath.Join(dir, "release")
			job := filepath.Join(dir, "job")
			writeTreeFile(t, metadata, initialMetadata, 0644)
			writeTreeFile(t, job, "success v0.4.0\n", 0600)
			if tc.owner != "" {
				writeTreeFile(t, filepath.Join(dir, "package-owner"), tc.owner, 0644)
			}
			if tc.rawOnly != "" {
				writeTreeFile(t, filepath.Join(dir, "raw-only"), tc.rawOnly, 0600)
			}
			m := &Manager{dir: dir, prefix: dir, metadata: metadata}
			current := m.installed()
			if current != (installState{Current: "v0.4.0", Variant: "full"}) {
				t.Fatalf("installed fixture = %+v", current)
			}
			if tc.newMetadata != "" {
				writeTreeFile(t, metadata, tc.newMetadata, 0644)
			}
			target := releaseIdentity{tag: "v0.5.0", variant: "full"}
			if tc.targetTag != "" {
				target.tag = tc.targetTag
			}
			if tc.targetVariant != "" {
				target.variant = tc.targetVariant
			}
			err := m.startWorkerMode(current, target, nil, tc.mode)
			if !errors.Is(err, tc.want) {
				t.Fatalf("startWorkerMode(%d) = %v, want %v", tc.mode, err, tc.want)
			}
			if raw, readErr := os.ReadFile(job); readErr != nil || string(raw) != "success v0.4.0\n" {
				t.Fatalf("job changed after rejection: %q, %v", raw, readErr)
			}
			if f, lockErr := m.lock(unix.LOCK_SH); lockErr != nil {
				t.Fatalf("worker lock was not released: %v", lockErr)
			} else {
				f.Close()
			}
		})
	}
}

func setupPackageDefaultWorkerFixture(t *testing.T, variant string, optOut bool) (*Manager, string) {
	t.Helper()
	root, exe, config := entwareTree(t)
	writeTreeFile(t, filepath.Join(root, "etc/init.d/rc.unslung"), "", 0755)
	writeTreeFile(t, filepath.Join(root, "etc/init.d/S99keenproxy"),
		"# KeenProxy Entware service\n: \"$KEENPROXY_SERVICE_LOCK_TOKEN\"\n", 0755)
	m := newEntware(root, exe, config, "arm64", slog.Default())
	if m == nil {
		t.Fatal("standard Entware installation was not recognized")
	}
	for _, dir := range []string{filepath.Dir(config), filepath.Dir(m.metadata), filepath.Join(root, "bin")} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/bin/sh", m.shell); err != nil {
		t.Fatal(err)
	}
	writeTreeFile(t, config, "mode: redirect\n", 0600)
	writeTreeFile(t, m.metadata, "current v0.4.0\nprevious v0.3.0\nvariant "+variant+"\n", 0644)
	writeTreeFile(t, filepath.Join(root, "bin/opkg"), "", 0755)
	if optOut {
		writeTreeFile(t, filepath.Join(filepath.Dir(m.metadata), "raw-only"), "1\n", 0600)
	}
	return m, root
}

func stubPackageDefaultInstallers(t *testing.T) {
	t.Helper()
	oldBootstrap, oldPackage := tools.Bootstrap, tools.PackageInstall
	tools.Bootstrap = []byte(`
[ ! -e /proc/self/fd/3 ] || exit 1
printf '%s\n' "$@" > "$KEENPROXY_PREFIX/raw-arguments"
`)
	tools.PackageInstall = []byte(`
[ ! -e /proc/self/fd/3 ] || exit 1
printf '%s\n' "$@" > "$KEENPROXY_PREFIX/package-arguments"
`)
	t.Cleanup(func() {
		tools.Bootstrap, tools.PackageInstall = oldBootstrap, oldPackage
	})
}

func packageDefaultWorkerRelease(variant string, packageAssets ...string) string {
	binary := "keenproxy-linux-arm64"
	if variant == "lite" {
		binary = "keenproxy-lite-linux-arm64"
	}
	names := []string{binary, "S99keenproxy", "install.sh", "SHA256SUMS"}
	return releaseAssetBody("v0.5.0", append(names, packageAssets...)...)
}

func mockPackageDefaultRelease(m *Manager, body string) {
	m.client = &http.Client{Transport: releaseTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
}

func readPackageDefaultWorkerArgs(t *testing.T, root, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(raw)
}

func assertPackageDefaultWorkerAbsent(t *testing.T, root, name string) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(root, name)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s exists unexpectedly: %v", name, err)
	}
}

func readPackageDefaultPreferencesJSON(t *testing.T, m *Manager) (map[string]any, string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(m.dir, "preferences.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("decode preferences %q: %v", raw, err)
	}
	return fields, string(raw)
}

func TestPackageDefaultWorkerChoiceDispatch(t *testing.T) {
	t.Run("saved_opt_out_keeps_manual_and_scheduled_raw", func(t *testing.T) {
		m, root := setupPackageDefaultWorkerFixture(t, "full", true)
		stubPackageDefaultInstallers(t)
		mockPackageDefaultRelease(m, packageDefaultWorkerRelease("full", "package-install.sh", "keenproxy.pem"))
		m.Check(context.Background(), true)
		if status := m.Status(); !status.PackageMigrationAvailable {
			t.Fatalf("eligible package migration was not offered: %+v", status)
		}
		if err := m.SetPreferences(Preferences{Enabled: true, Time: "04:30"}); err != nil {
			t.Fatal(err)
		}
		if err := m.Start("v0.5.0", false); err != nil {
			t.Fatalf("saved opt-out manual raw update: %v", err)
		}
		awaitWorkerResult(t, m, "success", "v0.5.0")
		const rawArgs = "--version\nv0.5.0\n--expect-current\nv0.4.0\n--expect-variant\nfull\n--no-pkg-install\n"
		if got := readPackageDefaultWorkerArgs(t, root, "raw-arguments"); got != rawArgs {
			t.Fatalf("manual raw args = %q, want %q", got, rawArgs)
		}
		assertPackageDefaultWorkerAbsent(t, root, "package-arguments")
		if err := os.Remove(filepath.Join(m.dir, "job")); err != nil {
			t.Fatal(err)
		}
		now := time.Date(2026, 12, 14, 4, 30, 0, 0, time.Local)
		if m.scheduled(context.Background(), func() time.Time { return now }) {
			t.Fatal("saved opt-out scheduled raw update requested busy retry")
		}
		awaitWorkerResult(t, m, "success", "v0.5.0")
		if got := readPackageDefaultWorkerArgs(t, root, "raw-arguments"); got != rawArgs {
			t.Fatalf("scheduled raw args = %q, want %q", got, rawArgs)
		}
		if marker, exists, err := markerContents(t, m); err != nil || !exists || marker != "1\n" {
			t.Fatalf("raw updates changed opt-out marker: %q %t %v", marker, exists, err)
		}
		fields, rawPrefs := readPackageDefaultPreferencesJSON(t, m)
		if fields["attempt_date"] != now.Format(time.DateOnly) {
			t.Fatalf("scheduled raw attempt_date = %v in %s", fields["attempt_date"], rawPrefs)
		}
	})

	t.Run("explicit_true_override_with_saved_opt_out", func(t *testing.T) {
		m, root := setupPackageDefaultWorkerFixture(t, "lite", true)
		stubPackageDefaultInstallers(t)
		mockPackageDefaultRelease(m, packageDefaultWorkerRelease("lite", "package-install.sh", "keenproxy.pem"))
		m.Check(context.Background(), true)
		if err := m.Install("v0.5.0", false, preferenceBool(true)); err != nil {
			t.Fatalf("explicit migration override: %v", err)
		}
		awaitWorkerResult(t, m, "success", "v0.5.0")
		const want = "--migrate\n--version\nv0.5.0\n--expect-current\nv0.4.0\n--expect-variant\nlite\n--lite\n"
		if got := readPackageDefaultWorkerArgs(t, root, "package-arguments"); got != want {
			t.Fatalf("explicit migration args = %q, want %q", got, want)
		}
		assertPackageDefaultWorkerAbsent(t, root, "raw-arguments")
		if marker, exists, err := markerContents(t, m); err != nil || !exists || marker != "1\n" {
			t.Fatalf("explicit migration changed saved opt-out: %q %t %v", marker, exists, err)
		}
	})

	t.Run("explicit_false_with_eligible_assets", func(t *testing.T) {
		m, root := setupPackageDefaultWorkerFixture(t, "full", false)
		stubPackageDefaultInstallers(t)
		mockPackageDefaultRelease(m, packageDefaultWorkerRelease("full", "package-install.sh", "keenproxy.pem"))
		m.Check(context.Background(), true)
		if err := m.Install("v0.5.0", false, preferenceBool(false)); err != nil {
			t.Fatalf("explicit raw choice with eligible assets: %v", err)
		}
		awaitWorkerResult(t, m, "success", "v0.5.0")
		const want = "--version\nv0.5.0\n--expect-current\nv0.4.0\n--expect-variant\nfull\n--no-pkg-install\n"
		if got := readPackageDefaultWorkerArgs(t, root, "raw-arguments"); got != want {
			t.Fatalf("explicit raw args = %q, want %q", got, want)
		}
		assertPackageDefaultWorkerAbsent(t, root, "package-arguments")
		if _, exists, err := markerContents(t, m); err != nil || exists {
			t.Fatalf("explicit raw choice persisted marker: %t %v", exists, err)
		}
	})

	t.Run("default_preference_migrates_without_marker", func(t *testing.T) {
		m, root := setupPackageDefaultWorkerFixture(t, "full", false)
		stubPackageDefaultInstallers(t)
		mockPackageDefaultRelease(m, packageDefaultWorkerRelease("full", "package-install.sh", "keenproxy.pem"))
		m.Check(context.Background(), true)
		if err := m.Start("v0.5.0", false); err != nil {
			t.Fatalf("default migration update: %v", err)
		}
		awaitWorkerResult(t, m, "success", "v0.5.0")
		const want = "--migrate\n--version\nv0.5.0\n--expect-current\nv0.4.0\n--expect-variant\nfull\n"
		if got := readPackageDefaultWorkerArgs(t, root, "package-arguments"); got != want {
			t.Fatalf("default migration args = %q, want %q", got, want)
		}
		assertPackageDefaultWorkerAbsent(t, root, "raw-arguments")
		if _, exists, err := markerContents(t, m); err != nil || exists {
			t.Fatalf("default migration created marker: %t %v", exists, err)
		}
	})

	t.Run("scheduled_default_migration_without_panel", func(t *testing.T) {
		m, root := setupPackageDefaultWorkerFixture(t, "full", false)
		stubPackageDefaultInstallers(t)
		mockPackageDefaultRelease(m, packageDefaultWorkerRelease("full", "package-install.sh", "keenproxy.pem"))
		if err := m.SetPreferences(Preferences{Enabled: true, Time: "04:30"}); err != nil {
			t.Fatal(err)
		}
		now := time.Date(2026, 12, 14, 4, 30, 0, 0, time.Local)
		if m.scheduled(context.Background(), func() time.Time { return now }) {
			t.Fatal("scheduled default migration requested busy retry")
		}
		awaitWorkerResult(t, m, "success", "v0.5.0")
		const want = "--migrate\n--version\nv0.5.0\n--expect-current\nv0.4.0\n--expect-variant\nfull\n"
		if got := readPackageDefaultWorkerArgs(t, root, "package-arguments"); got != want {
			t.Fatalf("scheduled migration args = %q, want %q", got, want)
		}
		assertPackageDefaultWorkerAbsent(t, root, "raw-arguments")
		if _, exists, err := markerContents(t, m); err != nil || exists {
			t.Fatalf("scheduled migration changed marker: %t %v", exists, err)
		}
		fields, rawPrefs := readPackageDefaultPreferencesJSON(t, m)
		if fields["attempt_date"] != now.Format(time.DateOnly) {
			t.Fatalf("scheduled migration attempt_date = %v in %s", fields["attempt_date"], rawPrefs)
		}
		if _, duplicated := fields["migrate_to_package"]; duplicated {
			t.Fatalf("preferences duplicated migration state: %s", rawPrefs)
		}
	})

	t.Run("scheduled_saved_opt_out_raw_args", func(t *testing.T) {
		m, root := setupPackageDefaultWorkerFixture(t, "lite", true)
		stubPackageDefaultInstallers(t)
		mockPackageDefaultRelease(m, packageDefaultWorkerRelease("lite", "package-install.sh", "keenproxy.pem"))
		if err := m.SetPreferences(Preferences{Enabled: true, Time: "04:30"}); err != nil {
			t.Fatal(err)
		}
		now := time.Date(2026, 12, 14, 4, 30, 0, 0, time.Local)
		if m.scheduled(context.Background(), func() time.Time { return now }) {
			t.Fatal("scheduled opt-out raw update requested busy retry")
		}
		awaitWorkerResult(t, m, "success", "v0.5.0")
		const want = "--version\nv0.5.0\n--expect-current\nv0.4.0\n--expect-variant\nlite\n--no-pkg-install\n--lite\n"
		if got := readPackageDefaultWorkerArgs(t, root, "raw-arguments"); got != want {
			t.Fatalf("scheduled opt-out raw args = %q, want %q", got, want)
		}
		assertPackageDefaultWorkerAbsent(t, root, "package-arguments")
		if marker, exists, err := markerContents(t, m); err != nil || !exists || marker != "1\n" {
			t.Fatalf("scheduled raw changed marker: %q %t %v", marker, exists, err)
		}
		fields, rawPrefs := readPackageDefaultPreferencesJSON(t, m)
		if fields["attempt_date"] != now.Format(time.DateOnly) {
			t.Fatalf("scheduled raw attempt_date = %v in %s", fields["attempt_date"], rawPrefs)
		}
	})

	t.Run("scheduled_ineligible_no_worker", func(t *testing.T) {
		m, root := setupPackageDefaultWorkerFixture(t, "full", false)
		stubPackageDefaultInstallers(t)
		mockPackageDefaultRelease(m, packageDefaultWorkerRelease("full"))
		if err := m.SetPreferences(Preferences{Enabled: true, Time: "04:30"}); err != nil {
			t.Fatal(err)
		}
		now := time.Date(2026, 12, 14, 4, 30, 0, 0, time.Local)
		if m.scheduled(context.Background(), func() time.Time { return now }) {
			t.Fatal("ineligible scheduled update requested busy retry")
		}
		assertPackageDefaultWorkerAbsent(t, root, "raw-arguments")
		assertPackageDefaultWorkerAbsent(t, root, "package-arguments")
		assertPackageDefaultWorkerAbsent(t, m.dir, "job")
		if status := m.Status(); status.Latest != "v0.5.0" || status.PackageMigrationAvailable {
			t.Fatalf("scheduled check did not prove ineligible release: %+v", status)
		}
		if _, exists, err := markerContents(t, m); err != nil || exists {
			t.Fatalf("ineligible scheduled update changed marker: %t %v", exists, err)
		}
		fields, rawPrefs := readPackageDefaultPreferencesJSON(t, m)
		if fields["attempt_date"] != now.Format(time.DateOnly) {
			t.Fatalf("ineligible scheduled attempt_date = %v in %s", fields["attempt_date"], rawPrefs)
		}
	})
}

func TestPackageDefaultSetPreferencesBlockedDuringWorkerPreflight(t *testing.T) {
	m, root := setupPackageDefaultWorkerFixture(t, "full", true)
	gate := filepath.Join(root, "preflight-gate")
	if err := unix.Mkfifo(gate, 0600); err != nil {
		t.Fatal(err)
	}
	oldInstaller := tools.PackageInstall
	tools.PackageInstall = []byte(`
read release < "$KEENPROXY_PREFIX/preflight-gate" || exit 1
[ "$release" = "go" ] || exit 1
[ ! -e /proc/self/fd/3 ] || exit 1
printf '%s\n' "$@" > "$KEENPROXY_PREFIX/migration-arguments"
`)
	t.Cleanup(func() { tools.PackageInstall = oldInstaller })

	mockPackageDefaultRelease(m, packageDefaultWorkerRelease("full", "package-install.sh", "keenproxy.pem"))
	m.Check(context.Background(), true)
	if status := m.Status(); !status.PackageMigrationAvailable {
		t.Fatalf("eligible package migration is not offered: %+v", status)
	}
	if err := m.Install("v0.5.0", false, preferenceBool(true)); err != nil {
		t.Fatalf("explicit migration did not start: %v", err)
	}
	// The worker holds job.lock throughout preflight, before any package transaction marker exists.
	managed, pending, blocked := m.packageState()
	if managed || pending || blocked != nil {
		t.Fatalf("preflight package state = (%t, %t, %v), want no marker block", managed, pending, blocked)
	}
	for _, migrate := range []bool{true, false} {
		err := m.SetPreferences(Preferences{
			Enabled: !migrate, Time: "05:15", MigrateToPackage: preferenceBool(migrate),
		})
		if !errors.Is(err, ErrBusy) {
			t.Fatalf("SetPreferences(%t) during worker preflight = %v, want ErrBusy", migrate, err)
		}
	}
	if marker, exists, err := markerContents(t, m); err != nil || !exists || marker != "1\n" {
		t.Fatalf("preflight preference attempts changed marker: %q %t %v", marker, exists, err)
	}
	if saved, err := m.settings(); err != nil || saved.Preferences.Enabled ||
		saved.Preferences.Time != defaultTime || saved.AttemptDate != "" {
		t.Fatalf("preflight preference attempts changed schedule: %+v, %v", saved, err)
	}
	if _, err := os.Stat(filepath.Join(m.dir, "preferences.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("preflight preference attempts created preferences.json: %v", err)
	}

	// Releasing the FIFO lets the already accepted explicit override finish unchanged.
	gateFile, err := os.OpenFile(gate, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gateFile.WriteString("go\n"); err != nil {
		gateFile.Close()
		t.Fatal(err)
	}
	if err := gateFile.Close(); err != nil {
		t.Fatal(err)
	}
	awaitWorkerResult(t, m, "success", "v0.5.0")
	const want = "--migrate\n--version\nv0.5.0\n--expect-current\nv0.4.0\n--expect-variant\nfull\n"
	if got := readPackageDefaultWorkerArgs(t, root, "migration-arguments"); got != want {
		t.Fatalf("accepted explicit override args = %q, want %q", got, want)
	}
	if marker, exists, err := markerContents(t, m); err != nil || !exists || marker != "1\n" {
		t.Fatalf("completed explicit override changed marker: %q %t %v", marker, exists, err)
	}
	if err := m.SetPreferences(Preferences{Enabled: true, Time: "04:30"}); err != nil {
		t.Fatalf("preferences remained blocked after worker completion: %v", err)
	}
}

func TestPackageDefaultPostLockMigrationTargetRejects(t *testing.T) {
	for _, tc := range []struct {
		name   string
		owner  bool
		target releaseIdentity
		mode   workerMode
	}{
		{name: "preferred_wrong_tag", target: releaseIdentity{tag: "v0.6.0", variant: "full"}, mode: workerMigratePreferred},
		{name: "preferred_wrong_variant", target: releaseIdentity{tag: "v0.5.0", variant: "lite"}, mode: workerMigratePreferred},
		{name: "explicit_wrong_tag", target: releaseIdentity{tag: "v0.4.0", variant: "full"}, mode: workerMigrateExplicit},
		{name: "explicit_wrong_variant", target: releaseIdentity{tag: "v0.5.0", variant: "lite"}, mode: workerMigrateExplicit},
		{name: "upgrade_wrong_tag", owner: true, target: releaseIdentity{tag: "v0.6.0", variant: "full"}, mode: workerUpgrade},
		{name: "upgrade_wrong_variant", owner: true, target: releaseIdentity{tag: "v0.5.0", variant: "lite"}, mode: workerUpgrade},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, _ := setupPackageDefaultWorkerFixture(t, "full", false)
			if tc.owner {
				writeTreeFile(t, filepath.Join(filepath.Dir(m.metadata), "package-owner"), "keenproxy\n", 0644)
			}
			mockPackageDefaultRelease(m, packageDefaultWorkerRelease("full", "package-install.sh", "keenproxy.pem"))
			m.Check(context.Background(), true)
			current := m.installed()
			wantCurrent := installState{
				Current:  "v0.4.0",
				Variant:  "full",
				Previous: releaseIdentity{tag: "v0.3.0", variant: "full"},
			}
			if current != wantCurrent {
				t.Fatalf("installed fixture = %+v, want %+v", current, wantCurrent)
			}
			if err := m.startWorkerMode(current, tc.target, nil, tc.mode); !errors.Is(err, ErrTarget) {
				t.Fatalf("startWorkerMode(%d, %+v) = %v, want ErrTarget", tc.mode, tc.target, err)
			}
			assertPackageDefaultWorkerAbsent(t, m.dir, "job")
			if f, lockErr := m.lock(unix.LOCK_SH); lockErr != nil {
				t.Fatalf("worker lock was not released: %v", lockErr)
			} else {
				f.Close()
			}
		})
	}
}

func TestPackageDefaultManagedUpgradeInstaller(t *testing.T) {
	for _, tc := range []struct {
		name, platform, variant, managerPath, signingAsset string
	}{
		{"Entware full", "entware", "full", "bin/opkg", "keenproxy.pem"},
		{"OpenWrt lite", "openwrt", "lite", "bin/opkg", "keenproxy.pub"},
		{"OpenWrt APK full", "openwrt", "full", "usr/bin/apk", "keenproxy.pem"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oldInstaller := tools.PackageInstall
			tools.PackageInstall = []byte(`
[ ! -e /proc/self/fd/3 ] || exit 1
printf '%s\n' "$KEENPROXY_PLATFORM" "$@" > "$KEENPROXY_PREFIX/upgrade-arguments"
`)
			t.Cleanup(func() { tools.PackageInstall = oldInstaller })

			var root, config string
			var m *Manager
			var assets []string
			packageName := "keenproxy"
			if tc.variant == "lite" {
				packageName = "keenproxy-lite"
			}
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
			const cfg = "mode: redirect\n"
			writeTreeFile(t, config, cfg, 0600)
			writeTreeFile(t, m.metadata, "current v0.4.0\nprevious v0.3.0\nvariant "+tc.variant+"\n", 0644)
			writeTreeFile(t, filepath.Join(filepath.Dir(m.metadata), "package-owner"), packageName+"\n", 0644)
			writeTreeFile(t, filepath.Join(root, tc.managerPath), "", 0755)
			if tc.platform == "openwrt" {
				firmware := "24.10.5"
				if tc.managerPath != "bin/opkg" {
					firmware = "25.12.0"
				}
				writeTreeFile(t, filepath.Join(root, "etc/openwrt_release"), "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='"+firmware+"'\n", 0644)
			}
			body := releaseAssetBody("v0.5.0", append(assets, "package-install.sh", tc.signingAsset)...)
			m.client = &http.Client{Transport: releaseTransport(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			m.Check(context.Background(), true)
			status := m.Status()
			if !status.Available || !status.PackageManaged || status.Previous != "" ||
				status.Latest != "v0.5.0" || status.PackageMigrationAvailable {
				t.Fatalf("package-managed status is wrong: %+v", status)
			}
			if err := m.SetPreferences(Preferences{Enabled: true, Time: "04:30"}); err != nil {
				t.Fatalf("schedule save failed on package-managed install: %v", err)
			}
			marker := filepath.Join(filepath.Dir(m.metadata), "raw-only")
			beforeMarker, beforeExists, err := markerContents(t, m)
			if err != nil {
				t.Fatal(err)
			}
			for _, migrate := range []bool{true, false} {
				err := m.SetPreferences(Preferences{
					Enabled: false, Time: "05:15", MigrateToPackage: preferenceBool(migrate),
				})
				if !errors.Is(err, ErrPackageManaged) {
					t.Fatalf("migration preference %t on package-managed install = %v", migrate, err)
				}
				after := m.Status().Preferences
				if !after.Enabled || after.Time != "04:30" {
					t.Fatalf("rejected migration preference %t changed schedule: %+v", migrate, after)
				}
				afterMarker, afterExists, err := markerContents(t, m)
				if err != nil || afterExists != beforeExists || afterMarker != beforeMarker {
					t.Fatalf("rejected migration preference %t changed marker %s: %q %t %v",
						migrate, marker, afterMarker, afterExists, err)
				}
			}
			if err := m.Start("v0.3.0", true); !errors.Is(err, ErrTarget) {
				t.Fatalf("package-managed rollback = %v", err)
			}
			if err := m.MigrateToPackage("v0.5.0"); !errors.Is(err, ErrMigrationUnavailable) {
				t.Fatalf("package-managed migration = %v", err)
			}
			if err := m.Start("v0.5.0", false); err != nil {
				t.Fatalf("package-managed upgrade did not start: %v", err)
			}
			awaitWorkerResult(t, m, "success", "v0.5.0")
			args, err := os.ReadFile(filepath.Join(root, "upgrade-arguments"))
			if err != nil {
				t.Fatal(err)
			}
			want := tc.platform + "\n--upgrade\n--version\nv0.5.0\n--expect-current\nv0.4.0\n--expect-variant\n" + tc.variant + "\n"
			if tc.variant == "lite" {
				want += "--lite\n"
			}
			if string(args) != want {
				t.Fatalf("package upgrade arguments = %q, want %q", args, want)
			}
			if saved, err := os.ReadFile(config); err != nil || string(saved) != cfg {
				t.Fatalf("package upgrade changed the retained configuration: %q, %v", saved, err)
			}

			// The saved schedule uses the same package upgrade path.
			if err := os.Remove(filepath.Join(m.dir, "job")); err != nil {
				t.Fatal(err)
			}
			if err := m.SetPreferences(Preferences{Enabled: true, Time: "04:31"}); err != nil {
				t.Fatal(err)
			}
			now := time.Date(2026, 12, 14, 4, 31, 0, 0, time.Local)
			m.scheduled(context.Background(), func() time.Time { return now })
			awaitWorkerResult(t, m, "success", "v0.5.0")
			if _, err := os.Stat(filepath.Join(m.dir, "job")); err != nil {
				t.Fatalf("scheduled package upgrade did not run: %v", err)
			}
			if scheduledArgs, err := os.ReadFile(filepath.Join(root, "upgrade-arguments")); err != nil || string(scheduledArgs) != want {
				t.Fatalf("scheduled package upgrade arguments = %q, %v, want %q", scheduledArgs, err, want)
			}
		})
	}
}

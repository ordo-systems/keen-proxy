//go:build linux

package update

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/tools"
	"github.com/stretchr/testify/require"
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
			require.Equal(t, installState{Current: "v0.4.0", Variant: "full"}, current, "installed fixture")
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
			require.ErrorIs(t, err, tc.want, "startWorkerMode(%d)", tc.mode)
			raw, readErr := os.ReadFile(job)
			require.NoError(t, readErr, "job changed after rejection")
			require.Equal(t, "success v0.4.0\n", string(raw), "job changed after rejection")
			f, lockErr := m.lock(unix.LOCK_SH)
			require.NoError(t, lockErr, "worker lock was not released")
			f.Close()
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
	require.NotNil(t, m, "standard Entware installation was not recognized")
	for _, dir := range []string{filepath.Dir(config), filepath.Dir(m.metadata), filepath.Join(root, "bin")} {
		require.NoError(t, os.MkdirAll(dir, 0755))
	}
	require.NoError(t, os.Symlink("/bin/sh", m.shell))
	writeTreeFile(t, config, "mode: redirect\n", 0600)
	writeTreeFile(t, m.metadata, "current v0.4.0\nprevious v0.3.0\nvariant "+variant+"\n", 0644)
	writeTreeFile(t, filepath.Join(root, "bin/opkg"), "", 0755)
	writeReadyEntwarePrereqs(t, root)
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
	require.NoError(t, err, "read %s", name)
	return string(raw)
}

func assertPackageDefaultWorkerAbsent(t *testing.T, root, name string) {
	t.Helper()
	_, err := os.Stat(filepath.Join(root, name))
	require.ErrorIs(t, err, os.ErrNotExist, "%s exists unexpectedly", name)
}

func readPackageDefaultPreferencesJSON(t *testing.T, m *Manager) (map[string]any, string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(m.dir, "preferences.json"))
	require.NoError(t, err)
	var fields map[string]any
	require.NoError(t, json.Unmarshal(raw, &fields), "decode preferences %q", raw)
	return fields, string(raw)
}

func TestPackageDefaultWorkerChoiceDispatch(t *testing.T) {
	t.Run("saved_opt_out_keeps_manual_and_scheduled_raw", func(t *testing.T) {
		m, root := setupPackageDefaultWorkerFixture(t, "full", true)
		stubPackageDefaultInstallers(t)
		mockPackageDefaultRelease(m, packageDefaultWorkerRelease("full", "package-install.sh", "keenproxy.pem"))
		m.Check(context.Background(), true)
		status := m.Status()
		require.True(t, status.PackageMigrationAvailable, "eligible package migration was not offered: %+v", status)
		require.NoError(t, m.SetPreferences(Preferences{Enabled: true, Time: "04:30"}))
		require.NoError(t, m.Start("v0.5.0", false), "saved opt-out manual raw update")
		awaitWorkerResult(t, m, "success", "v0.5.0")
		const rawArgs = "--version\nv0.5.0\n--expect-current\nv0.4.0\n--expect-variant\nfull\n--no-pkg-install\n"
		require.Equal(t, rawArgs, readPackageDefaultWorkerArgs(t, root, "raw-arguments"), "manual raw args")
		assertPackageDefaultWorkerAbsent(t, root, "package-arguments")
		require.NoError(t, os.Remove(filepath.Join(m.dir, "job")))
		now := time.Date(2026, 12, 14, 4, 30, 0, 0, time.Local)
		require.False(t, m.scheduled(context.Background(), func() time.Time { return now }), "saved opt-out scheduled raw update requested busy retry")
		awaitWorkerResult(t, m, "success", "v0.5.0")
		require.Equal(t, rawArgs, readPackageDefaultWorkerArgs(t, root, "raw-arguments"), "scheduled raw args")
		marker, exists, err := markerContents(t, m)
		require.NoError(t, err, "raw updates changed opt-out marker")
		require.True(t, exists, "raw updates changed opt-out marker")
		require.Equal(t, "1\n", marker, "raw updates changed opt-out marker")
		fields, rawPrefs := readPackageDefaultPreferencesJSON(t, m)
		require.Equal(t, now.Format(time.DateOnly), fields["attempt_date"], "scheduled raw attempt_date in %s", rawPrefs)
	})

	t.Run("explicit_true_override_with_saved_opt_out", func(t *testing.T) {
		m, root := setupPackageDefaultWorkerFixture(t, "lite", true)
		stubPackageDefaultInstallers(t)
		mockPackageDefaultRelease(m, packageDefaultWorkerRelease("lite", "package-install.sh", "keenproxy.pem"))
		m.Check(context.Background(), true)
		require.NoError(t, m.Install("v0.5.0", false, preferenceBool(true)), "explicit migration override")
		awaitWorkerResult(t, m, "success", "v0.5.0")
		const want = "--migrate\n--version\nv0.5.0\n--expect-current\nv0.4.0\n--expect-variant\nlite\n--lite\n"
		require.Equal(t, want, readPackageDefaultWorkerArgs(t, root, "package-arguments"), "explicit migration args")
		assertPackageDefaultWorkerAbsent(t, root, "raw-arguments")
		marker, exists, err := markerContents(t, m)
		require.NoError(t, err, "explicit migration changed saved opt-out")
		require.True(t, exists, "explicit migration changed saved opt-out")
		require.Equal(t, "1\n", marker, "explicit migration changed saved opt-out")
	})

	t.Run("explicit_false_with_eligible_assets", func(t *testing.T) {
		m, root := setupPackageDefaultWorkerFixture(t, "full", false)
		stubPackageDefaultInstallers(t)
		mockPackageDefaultRelease(m, packageDefaultWorkerRelease("full", "package-install.sh", "keenproxy.pem"))
		m.Check(context.Background(), true)
		require.NoError(t, m.Install("v0.5.0", false, preferenceBool(false)), "explicit raw choice with eligible assets")
		awaitWorkerResult(t, m, "success", "v0.5.0")
		const want = "--version\nv0.5.0\n--expect-current\nv0.4.0\n--expect-variant\nfull\n--no-pkg-install\n"
		require.Equal(t, want, readPackageDefaultWorkerArgs(t, root, "raw-arguments"), "explicit raw args")
		assertPackageDefaultWorkerAbsent(t, root, "package-arguments")
		_, exists, err := markerContents(t, m)
		require.NoError(t, err, "explicit raw choice persisted marker")
		require.False(t, exists, "explicit raw choice persisted marker")
	})

	t.Run("default_preference_migrates_without_marker", func(t *testing.T) {
		m, root := setupPackageDefaultWorkerFixture(t, "full", false)
		stubPackageDefaultInstallers(t)
		mockPackageDefaultRelease(m, packageDefaultWorkerRelease("full", "package-install.sh", "keenproxy.pem"))
		m.Check(context.Background(), true)
		require.NoError(t, m.Start("v0.5.0", false), "default migration update")
		awaitWorkerResult(t, m, "success", "v0.5.0")
		const want = "--migrate\n--version\nv0.5.0\n--expect-current\nv0.4.0\n--expect-variant\nfull\n"
		require.Equal(t, want, readPackageDefaultWorkerArgs(t, root, "package-arguments"), "default migration args")
		assertPackageDefaultWorkerAbsent(t, root, "raw-arguments")
		_, exists, err := markerContents(t, m)
		require.NoError(t, err, "default migration created marker")
		require.False(t, exists, "default migration created marker")
	})

	t.Run("scheduled_default_migration_without_panel", func(t *testing.T) {
		m, root := setupPackageDefaultWorkerFixture(t, "full", false)
		stubPackageDefaultInstallers(t)
		mockPackageDefaultRelease(m, packageDefaultWorkerRelease("full", "package-install.sh", "keenproxy.pem"))
		require.NoError(t, m.SetPreferences(Preferences{Enabled: true, Time: "04:30"}))
		now := time.Date(2026, 12, 14, 4, 30, 0, 0, time.Local)
		require.False(t, m.scheduled(context.Background(), func() time.Time { return now }), "scheduled default migration requested busy retry")
		awaitWorkerResult(t, m, "success", "v0.5.0")
		const want = "--migrate\n--version\nv0.5.0\n--expect-current\nv0.4.0\n--expect-variant\nfull\n"
		require.Equal(t, want, readPackageDefaultWorkerArgs(t, root, "package-arguments"), "scheduled migration args")
		assertPackageDefaultWorkerAbsent(t, root, "raw-arguments")
		_, exists, err := markerContents(t, m)
		require.NoError(t, err, "scheduled migration changed marker")
		require.False(t, exists, "scheduled migration changed marker")
		fields, rawPrefs := readPackageDefaultPreferencesJSON(t, m)
		require.Equal(t, now.Format(time.DateOnly), fields["attempt_date"], "scheduled migration attempt_date in %s", rawPrefs)
		require.NotContains(t, fields, "migrate_to_package", "preferences duplicated migration state: %s", rawPrefs)
	})

	t.Run("scheduled_saved_opt_out_raw_args", func(t *testing.T) {
		m, root := setupPackageDefaultWorkerFixture(t, "lite", true)
		stubPackageDefaultInstallers(t)
		mockPackageDefaultRelease(m, packageDefaultWorkerRelease("lite", "package-install.sh", "keenproxy.pem"))
		require.NoError(t, m.SetPreferences(Preferences{Enabled: true, Time: "04:30"}))
		now := time.Date(2026, 12, 14, 4, 30, 0, 0, time.Local)
		require.False(t, m.scheduled(context.Background(), func() time.Time { return now }), "scheduled opt-out raw update requested busy retry")
		awaitWorkerResult(t, m, "success", "v0.5.0")
		const want = "--version\nv0.5.0\n--expect-current\nv0.4.0\n--expect-variant\nlite\n--no-pkg-install\n--lite\n"
		require.Equal(t, want, readPackageDefaultWorkerArgs(t, root, "raw-arguments"), "scheduled opt-out raw args")
		assertPackageDefaultWorkerAbsent(t, root, "package-arguments")
		marker, exists, err := markerContents(t, m)
		require.NoError(t, err, "scheduled raw changed marker")
		require.True(t, exists, "scheduled raw changed marker")
		require.Equal(t, "1\n", marker, "scheduled raw changed marker")
		fields, rawPrefs := readPackageDefaultPreferencesJSON(t, m)
		require.Equal(t, now.Format(time.DateOnly), fields["attempt_date"], "scheduled raw attempt_date in %s", rawPrefs)
	})

	t.Run("scheduled_ineligible_no_worker", func(t *testing.T) {
		m, root := setupPackageDefaultWorkerFixture(t, "full", false)
		stubPackageDefaultInstallers(t)
		mockPackageDefaultRelease(m, packageDefaultWorkerRelease("full"))
		require.NoError(t, m.SetPreferences(Preferences{Enabled: true, Time: "04:30"}))
		now := time.Date(2026, 12, 14, 4, 30, 0, 0, time.Local)
		require.False(t, m.scheduled(context.Background(), func() time.Time { return now }), "ineligible scheduled update requested busy retry")
		assertPackageDefaultWorkerAbsent(t, root, "raw-arguments")
		assertPackageDefaultWorkerAbsent(t, root, "package-arguments")
		assertPackageDefaultWorkerAbsent(t, m.dir, "job")
		status := m.Status()
		require.Equal(t, "v0.5.0", status.Latest, "scheduled check did not prove ineligible release: %+v", status)
		require.False(t, status.PackageMigrationAvailable, "scheduled check did not prove ineligible release: %+v", status)
		_, exists, err := markerContents(t, m)
		require.NoError(t, err, "ineligible scheduled update changed marker")
		require.False(t, exists, "ineligible scheduled update changed marker")
		fields, rawPrefs := readPackageDefaultPreferencesJSON(t, m)
		require.Equal(t, now.Format(time.DateOnly), fields["attempt_date"], "ineligible scheduled attempt_date in %s", rawPrefs)
	})
}

func TestPackageDefaultSetPreferencesBlockedDuringWorkerPreflight(t *testing.T) {
	m, root := setupPackageDefaultWorkerFixture(t, "full", true)
	gate := filepath.Join(root, "preflight-gate")
	require.NoError(t, unix.Mkfifo(gate, 0600))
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
	status := m.Status()
	require.True(t, status.PackageMigrationAvailable, "eligible package migration is not offered: %+v", status)
	require.NoError(t, m.Install("v0.5.0", false, preferenceBool(true)), "explicit migration did not start")
	// The worker holds job.lock throughout preflight, before any package transaction marker exists.
	managed, pending, blocked := m.packageState()
	require.False(t, managed, "preflight package state want no marker block")
	require.False(t, pending, "preflight package state want no marker block")
	require.NoError(t, blocked, "preflight package state want no marker block")
	for _, migrate := range []bool{true, false} {
		err := m.SetPreferences(Preferences{
			Enabled: !migrate, Time: "05:15", MigrateToPackage: preferenceBool(migrate),
		})
		require.ErrorIs(t, err, ErrBusy, "SetPreferences(%t) during worker preflight", migrate)
	}
	marker, exists, err := markerContents(t, m)
	require.NoError(t, err, "preflight preference attempts changed marker")
	require.True(t, exists, "preflight preference attempts changed marker")
	require.Equal(t, "1\n", marker, "preflight preference attempts changed marker")
	saved, err := m.settings()
	require.NoError(t, err, "preflight preference attempts changed schedule")
	require.False(t, saved.Preferences.Enabled, "preflight preference attempts changed schedule: %+v", saved)
	require.Equal(t, defaultTime, saved.Preferences.Time, "preflight preference attempts changed schedule: %+v", saved)
	require.Empty(t, saved.AttemptDate, "preflight preference attempts changed schedule: %+v", saved)
	_, err = os.Stat(filepath.Join(m.dir, "preferences.json"))
	require.ErrorIs(t, err, os.ErrNotExist, "preflight preference attempts created preferences.json")

	// Releasing the FIFO lets the already accepted explicit override finish unchanged.
	gateFile, err := os.OpenFile(gate, os.O_WRONLY, 0)
	require.NoError(t, err)
	if _, err := gateFile.WriteString("go\n"); err != nil {
		gateFile.Close()
		require.NoError(t, err)
	}
	require.NoError(t, gateFile.Close())
	awaitWorkerResult(t, m, "success", "v0.5.0")
	const want = "--migrate\n--version\nv0.5.0\n--expect-current\nv0.4.0\n--expect-variant\nfull\n"
	require.Equal(t, want, readPackageDefaultWorkerArgs(t, root, "migration-arguments"), "accepted explicit override args")
	marker, exists, err = markerContents(t, m)
	require.NoError(t, err, "completed explicit override changed marker")
	require.True(t, exists, "completed explicit override changed marker")
	require.Equal(t, "1\n", marker, "completed explicit override changed marker")
	require.NoError(t, m.SetPreferences(Preferences{Enabled: true, Time: "04:30"}), "preferences remained blocked after worker completion")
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
			require.Equal(t, wantCurrent, current, "installed fixture")
			require.ErrorIs(t, m.startWorkerMode(current, tc.target, nil, tc.mode), ErrTarget, "startWorkerMode(%d, %+v)", tc.mode, tc.target)
			assertPackageDefaultWorkerAbsent(t, m.dir, "job")
			f, lockErr := m.lock(unix.LOCK_SH)
			require.NoError(t, lockErr, "worker lock was not released")
			f.Close()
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
			require.NotNil(t, m, "standard install was not recognized")
			for _, dir := range []string{filepath.Dir(config), filepath.Dir(m.metadata), filepath.Dir(filepath.Join(root, tc.managerPath))} {
				require.NoError(t, os.MkdirAll(dir, 0755))
			}
			require.NoError(t, os.Symlink("/bin/sh", m.shell))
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
			require.True(t, status.Available, "package-managed status is wrong: %+v", status)
			require.True(t, status.PackageManaged, "package-managed status is wrong: %+v", status)
			require.Empty(t, status.Previous, "package-managed status is wrong: %+v", status)
			require.Equal(t, "v0.5.0", status.Latest, "package-managed status is wrong: %+v", status)
			require.False(t, status.PackageMigrationAvailable, "package-managed status is wrong: %+v", status)
			require.NoError(t, m.SetPreferences(Preferences{Enabled: true, Time: "04:30"}), "schedule save failed on package-managed install")
			marker := filepath.Join(filepath.Dir(m.metadata), "raw-only")
			beforeMarker, beforeExists, err := markerContents(t, m)
			require.NoError(t, err)
			for _, migrate := range []bool{true, false} {
				err := m.SetPreferences(Preferences{
					Enabled: false, Time: "05:15", MigrateToPackage: preferenceBool(migrate),
				})
				require.ErrorIs(t, err, ErrPackageManaged, "migration preference %t on package-managed install", migrate)
				after := m.Status().Preferences
				require.True(t, after.Enabled, "rejected migration preference %t changed schedule: %+v", migrate, after)
				require.Equal(t, "04:30", after.Time, "rejected migration preference %t changed schedule: %+v", migrate, after)
				afterMarker, afterExists, err := markerContents(t, m)
				require.NoError(t, err, "rejected migration preference %t changed marker %s", migrate, marker)
				require.Equal(t, beforeExists, afterExists, "rejected migration preference %t changed marker %s", migrate, marker)
				require.Equal(t, beforeMarker, afterMarker, "rejected migration preference %t changed marker %s", migrate, marker)
			}
			require.ErrorIs(t, m.Start("v0.3.0", true), ErrTarget, "package-managed rollback")
			require.ErrorIs(t, m.MigrateToPackage("v0.5.0"), ErrMigrationUnavailable, "package-managed migration")
			require.NoError(t, m.Start("v0.5.0", false), "package-managed upgrade did not start")
			awaitWorkerResult(t, m, "success", "v0.5.0")
			args, err := os.ReadFile(filepath.Join(root, "upgrade-arguments"))
			require.NoError(t, err)
			want := tc.platform + "\n--upgrade\n--version\nv0.5.0\n--expect-current\nv0.4.0\n--expect-variant\n" + tc.variant + "\n"
			if tc.variant == "lite" {
				want += "--lite\n"
			}
			require.Equal(t, want, string(args), "package upgrade arguments")
			saved, err := os.ReadFile(config)
			require.NoError(t, err, "package upgrade changed the retained configuration")
			require.Equal(t, cfg, string(saved), "package upgrade changed the retained configuration")

			// The saved schedule uses the same package upgrade path.
			require.NoError(t, os.Remove(filepath.Join(m.dir, "job")))
			require.NoError(t, m.SetPreferences(Preferences{Enabled: true, Time: "04:31"}))
			now := time.Date(2026, 12, 14, 4, 31, 0, 0, time.Local)
			m.scheduled(context.Background(), func() time.Time { return now })
			awaitWorkerResult(t, m, "success", "v0.5.0")
			_, err = os.Stat(filepath.Join(m.dir, "job"))
			require.NoError(t, err, "scheduled package upgrade did not run")
			scheduledArgs, err := os.ReadFile(filepath.Join(root, "upgrade-arguments"))
			require.NoError(t, err, "scheduled package upgrade arguments")
			require.Equal(t, want, string(scheduledArgs), "scheduled package upgrade arguments")
		})
	}
}

func TestMigrationBlockedWhenEntwarePrereqsMissing(t *testing.T) {
	for _, missing := range []struct {
		name string
		rel  string
	}{
		{name: "missing_flock", rel: "bin/flock"},
		{name: "missing_openssl", rel: "bin/openssl"},
	} {
		t.Run(missing.name, func(t *testing.T) {
			oldBootstrap, oldPackage := tools.Bootstrap, tools.PackageInstall
			tools.Bootstrap = []byte("printf '%s\\n' \"$@\" > \"$KEENPROXY_PREFIX/raw-args\"\n")
			tools.PackageInstall = []byte("printf '%s\\n' \"$@\" > \"$KEENPROXY_PREFIX/pkg-args\"\n")
			t.Cleanup(func() { tools.Bootstrap, tools.PackageInstall = oldBootstrap, oldPackage })

			m, root := setupPackageDefaultWorkerFixture(t, "full", false)
			require.NoError(t, os.Remove(filepath.Join(root, missing.rel)))
			mockPackageDefaultRelease(m, packageDefaultWorkerRelease("full", "package-install.sh", "keenproxy.pem"))
			m.Check(context.Background(), true)

			// Preferred, explicit, and scheduled migrations are all rejected with a wrapped ErrMigrationUnavailable.
			for _, migErr := range []error{
				m.Start("v0.5.0", false),
				m.Install("v0.5.0", false, preferenceBool(true)),
				m.MigrateToPackage("v0.5.0"),
				m.startWorkerMode(m.installed(), releaseIdentity{tag: "v0.5.0", variant: "full"}, tools.PackageInstall, workerMigratePreferred),
			} {
				require.ErrorIs(t, migErr, ErrMigrationUnavailable)
				require.ErrorContains(t, migErr, "entware prerequisites not ready")
			}
			assertPackageDefaultWorkerAbsent(t, root, "pkg-args")

			// Explicit raw standalone update still succeeds.
			require.NoError(t, m.Install("v0.5.0", false, preferenceBool(false)))
			awaitWorkerResult(t, m, "success", "v0.5.0")
			_, err := os.Stat(filepath.Join(root, "raw-args"))
			require.NoError(t, err, "standalone update did not run")

			// Rollback still succeeds.
			require.NoError(t, os.Remove(filepath.Join(root, "raw-args")))
			require.NoError(t, m.Start("v0.3.0", true))
			awaitWorkerResult(t, m, "success", "v0.3.0")
			_, err = os.Stat(filepath.Join(root, "raw-args"))
			require.NoError(t, err, "rollback did not run")

			// Existing package-managed upgrade still succeeds even without Entware prereqs.
			writeTreeFile(t, filepath.Join(filepath.Dir(m.metadata), "package-owner"), "keenproxy\n", 0644)
			require.NoError(t, m.Start("v0.5.0", false))
			awaitWorkerResult(t, m, "success", "v0.5.0")
			_, err = os.Stat(filepath.Join(root, "pkg-args"))
			require.NoError(t, err, "package upgrade did not run")
		})
	}
}

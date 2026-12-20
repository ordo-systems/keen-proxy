//go:build linux

package update

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestPackageMigrationUnsupportedPlatformDetection(t *testing.T) {
	for _, tc := range []struct {
		name, platform, arch, release string
		writeFile                     bool
		want                          bool
	}{
		{name: "entware_386", platform: "entware", arch: "386", want: true},
		{name: "entware_amd64", platform: "entware", arch: "amd64"},
		{name: "entware_unknown_arch", platform: "entware"},
		{name: "openwrt_24_10", platform: "openwrt", arch: "arm64", writeFile: true,
			release: "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='24.10.5'\n"},
		{name: "openwrt_25_12_double_quoted", platform: "openwrt", arch: "arm64", writeFile: true,
			release: "DISTRIB_ID=\"OpenWrt\"\nDISTRIB_RELEASE=\"25.12\"\n"},
		{name: "openwrt_23_05", platform: "openwrt", arch: "arm64", writeFile: true,
			release: "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='23.05.5'\n", want: true},
		{name: "openwrt_22_03", platform: "openwrt", arch: "arm64", writeFile: true,
			release: "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='22.03.7'\n", want: true},
		{name: "openwrt_missing_release_file", platform: "openwrt", arch: "arm64"},
		{name: "openwrt_unquoted_release", platform: "openwrt", arch: "arm64", writeFile: true,
			release: "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE=23.05.5\n"},
		{name: "openwrt_empty_release", platform: "openwrt", arch: "arm64", writeFile: true,
			release: "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE=''\n"},
		{name: "openwrt_unterminated_release", platform: "openwrt", arch: "arm64", writeFile: true,
			release: "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='23.05.5\n"},
		{name: "openwrt_non_numeric_release", platform: "openwrt", arch: "arm64", writeFile: true,
			release: "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='snapshot'\n"},
		{name: "openwrt_duplicate_release", platform: "openwrt", arch: "arm64", writeFile: true,
			release: "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='23.05.5'\nDISTRIB_RELEASE='23.05.5'\n"},
		{name: "openwrt_missing_identity", platform: "openwrt", arch: "arm64", writeFile: true,
			release: "DISTRIB_RELEASE='23.05.5'\n"},
		{name: "openwrt_duplicate_identity", platform: "openwrt", arch: "arm64", writeFile: true,
			release: "DISTRIB_ID='OpenWrt'\nDISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='23.05.5'\n"},
		{name: "openwrt_conflicting_identity", platform: "openwrt", arch: "arm64", writeFile: true,
			release: "DISTRIB_ID='OpenWrt'\nDISTRIB_ID='Keenetic'\nDISTRIB_RELEASE='23.05.5'\n"},
		{name: "openwrt_unexpected_identity", platform: "openwrt", arch: "arm64", writeFile: true,
			release: "DISTRIB_ID='Keenetic'\nDISTRIB_RELEASE='23.05.5'\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if tc.writeFile {
				path := filepath.Join(root, "etc/openwrt_release")
				require.NoError(t, os.MkdirAll(filepath.Dir(path), 0700))
				writeTreeFile(t, path, tc.release, 0644)
			}
			m := &Manager{prefix: root, platform: tc.platform, arch: tc.arch}
			require.Equal(t, tc.want, m.packageMigrationUnsupported(), "packageMigrationUnsupported")
		})
	}
	t.Run("non_regular_release", func(t *testing.T) {
		root := t.TempDir()
		path := filepath.Join(root, "etc/openwrt_release")
		require.NoError(t, os.MkdirAll(path, 0700))
		m := &Manager{prefix: root, platform: "openwrt", arch: "arm64"}
		require.False(t, m.packageMigrationUnsupported(), "non-regular OpenWrt release file was treated as deterministic incompatibility")
	})
}

func packageMigrationWorkerFixture(t *testing.T, platform string) (*Manager, string) {
	t.Helper()
	var root, exe, config string
	var m *Manager
	var rawAssets []string
	switch platform {
	case "entware":
		root, exe, config = entwareTree(t)
		writeTreeFile(t, filepath.Join(root, "etc/init.d/rc.unslung"), "", 0755)
		writeTreeFile(t, filepath.Join(root, "etc/init.d/S99keenproxy"),
			"# KeenProxy Entware service\n: \"$KEENPROXY_SERVICE_LOCK_TOKEN\"\n", 0755)
		m = newEntware(root, exe, config, "386", slog.Default())
		rawAssets = []string{"keenproxy-linux-386", "S99keenproxy", "install.sh", "SHA256SUMS"}
	case "openwrt":
		root, exe, config = openWrtTree(t)
		writeTreeFile(t, filepath.Join(root, "etc/init.d/keenproxy"),
			"# KeenProxy OpenWrt service\n: \"$KEENPROXY_SERVICE_LOCK_TOKEN\"\n", 0755)
		m = newOpenWrt(root, exe, config, "arm64", slog.Default())
		rawAssets = []string{"keenproxy-linux-arm64", "keenproxy.openwrt", "SHA256SUMS"}
	default:
		require.FailNowf(t, "unexpected fixture platform", "%q", platform)
	}
	require.NotNil(t, m, "fixture installation was not recognized")
	for _, dir := range []string{filepath.Dir(config), filepath.Dir(m.metadata), filepath.Join(root, "bin")} {
		require.NoError(t, os.MkdirAll(dir, 0755))
	}
	require.NoError(t, os.Symlink("/bin/sh", m.shell))
	writeTreeFile(t, config, "mode: redirect\n", 0600)
	writeTreeFile(t, m.metadata, "current v0.4.0\nprevious v0.3.0\nvariant full\n", 0644)
	writeTreeFile(t, filepath.Join(root, "bin/opkg"), "", 0755)
	asset := "keenproxy.pem"
	if platform == "openwrt" {
		asset = "keenproxy.pub"
	}
	return m, releaseAssetBody("v0.5.0", append(rawAssets, "package-install.sh", asset)...)
}

func TestPackageDefaultUnsupportedPlatformKeepsRawUpdates(t *testing.T) {
	for _, tc := range []struct {
		name, platform string
	}{
		{"entware_386", "entware"},
		{"openwrt_23_05", "openwrt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, body := packageMigrationWorkerFixture(t, tc.platform)
			stubPackageDefaultInstallers(t)
			mockPackageDefaultRelease(m, body)
			m.Check(context.Background(), true)

			status := m.Status()
			require.True(t, status.Available, "unsupported platform status = %+v", status)
			require.Equal(t, "v0.5.0", status.Latest, "unsupported platform status = %+v", status)
			require.False(t, status.PackageManaged, "unsupported platform status = %+v", status)
			require.True(t, status.PackageMigrationUnsupported, "unsupported platform status = %+v", status)
			require.False(t, status.PackageMigrationAvailable, "unsupported platform status = %+v", status)
			require.NotNil(t, status.Preferences.MigrateToPackage, "unsupported platform did not expose effective raw preference: %+v", status.Preferences)
			require.False(t, *status.Preferences.MigrateToPackage, "unsupported platform did not expose effective raw preference: %+v", status.Preferences)
			marker, exists, err := markerContents(t, m)
			require.NoError(t, err, "status created raw-only marker: %q", marker)
			require.False(t, exists, "status created raw-only marker: %q", marker)

			require.ErrorIs(t, m.MigrateToPackage("v0.5.0"), ErrMigrationUnavailable, "explicit migration on unsupported platform")
			require.ErrorIs(t, m.Install("v0.5.0", false, preferenceBool(true)), ErrMigrationUnavailable, "explicit migration install on unsupported platform")
			assertPackageDefaultWorkerAbsent(t, m.prefix, "raw-arguments")
			assertPackageDefaultWorkerAbsent(t, m.prefix, "package-arguments")
			_, exists, err = markerContents(t, m)
			require.NoError(t, err, "explicit migration rejection changed raw-only marker")
			require.False(t, exists, "explicit migration rejection changed raw-only marker")

			require.NoError(t, m.Start("v0.5.0", false), "default manual update on unsupported platform")
			awaitWorkerResult(t, m, "success", "v0.5.0")
			const wantRaw = "--version\nv0.5.0\n--expect-current\nv0.4.0\n--expect-variant\nfull\n--no-pkg-install\n"
			root := m.prefix
			require.Equal(t, wantRaw, readPackageDefaultWorkerArgs(t, root, "raw-arguments"), "manual raw arguments")
			assertPackageDefaultWorkerAbsent(t, root, "package-arguments")
			_, exists, err = markerContents(t, m)
			require.NoError(t, err, "manual raw update wrote raw-only marker")
			require.False(t, exists, "manual raw update wrote raw-only marker")

			require.NoError(t, os.Remove(filepath.Join(m.dir, "job")))
			require.NoError(t, os.Remove(filepath.Join(root, "raw-arguments")))
			require.NoError(t, m.SetPreferences(Preferences{Enabled: true, Time: "04:30"}))
			now := time.Date(2026, 12, 14, 4, 30, 0, 0, time.Local)
			require.False(t, m.scheduled(context.Background(), func() time.Time { return now }), "unsupported scheduled raw update requested a busy retry")
			awaitWorkerResult(t, m, "success", "v0.5.0")
			require.Equal(t, wantRaw, readPackageDefaultWorkerArgs(t, root, "raw-arguments"), "scheduled raw arguments")
			assertPackageDefaultWorkerAbsent(t, root, "package-arguments")
			_, exists, err = markerContents(t, m)
			require.NoError(t, err, "scheduled raw update wrote raw-only marker")
			require.False(t, exists, "scheduled raw update wrote raw-only marker")
			saved, err := m.settings()
			require.NoError(t, err, "scheduled raw attempt")
			require.Equal(t, now.Format(time.DateOnly), saved.AttemptDate, "scheduled raw attempt: %+v", saved)
			got := m.Status().Preferences
			require.NotNil(t, got.MigrateToPackage, "scheduled raw update changed effective preference: %+v", got)
			require.False(t, *got.MigrateToPackage, "scheduled raw update changed effective preference: %+v", got)

			require.NoError(t, m.SetPreferences(Preferences{Enabled: false, Time: "04:00", MigrateToPackage: preferenceBool(false)}), "explicit opt-out on unsupported platform")
			marker, exists, err = markerContents(t, m)
			require.NoError(t, err, "explicit opt-out marker")
			require.True(t, exists, "explicit opt-out marker")
			require.Equal(t, "1\n", marker, "explicit opt-out marker")
			require.NoError(t, m.SetPreferences(Preferences{Enabled: false, Time: "04:00", MigrateToPackage: preferenceBool(true)}), "opt-out removal on unsupported platform")
			_, exists, err = markerContents(t, m)
			require.NoError(t, err, "opt-out removal left marker")
			require.False(t, exists, "opt-out removal left marker")
			got = m.Status().Preferences
			require.NotNil(t, got.MigrateToPackage, "effective preference changed after marker removal: %+v", got)
			require.False(t, *got.MigrateToPackage, "effective preference changed after marker removal: %+v", got)
		})
	}
}

func TestPackageDefaultSupportedPlatformMissingPackageAssetsFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name, body string
	}{
		{"missing_package_assets", packageDefaultWorkerRelease("full")},
		{"rejected_signing_asset", packageDefaultWorkerRelease("full", "package-install.sh", "keenproxy.pub")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, root := setupPackageDefaultWorkerFixture(t, "full", false)
			stubPackageDefaultInstallers(t)
			mockPackageDefaultRelease(m, tc.body)
			m.Check(context.Background(), true)

			status := m.Status()
			require.True(t, status.Available, "supported platform missing package assets status = %+v", status)
			require.Equal(t, "v0.5.0", status.Latest, "supported platform missing package assets status = %+v", status)
			require.False(t, status.PackageMigrationUnsupported, "supported platform missing package assets status = %+v", status)
			require.False(t, status.PackageMigrationAvailable, "supported platform missing package assets status = %+v", status)
			require.False(t, status.PackageManaged, "supported platform missing package assets status = %+v", status)
			prefs := status.Preferences
			require.NotNil(t, prefs.MigrateToPackage, "supported platform switched raw preference because package assets are missing: %+v", prefs)
			require.True(t, *prefs.MigrateToPackage, "supported platform switched raw preference because package assets are missing: %+v", prefs)
			_, exists, err := markerContents(t, m)
			require.NoError(t, err, "status wrote raw-only marker")
			require.False(t, exists, "status wrote raw-only marker")
			require.ErrorIs(t, m.Start("v0.5.0", false), ErrMigrationUnavailable, "default update without package assets")
			require.ErrorIs(t, m.MigrateToPackage("v0.5.0"), ErrMigrationUnavailable, "explicit migration without package assets")
			require.NoError(t, m.SetPreferences(Preferences{Enabled: true, Time: "04:30"}))
			now := time.Date(2026, 12, 14, 4, 30, 0, 0, time.Local)
			require.False(t, m.scheduled(context.Background(), func() time.Time { return now }), "scheduled update without package assets requested a busy retry")
			assertPackageDefaultWorkerAbsent(t, root, "raw-arguments")
			assertPackageDefaultWorkerAbsent(t, root, "package-arguments")
			assertPackageDefaultWorkerAbsent(t, m.dir, "job")
			_, exists, err = markerContents(t, m)
			require.NoError(t, err, "scheduled rejection wrote raw-only marker")
			require.False(t, exists, "scheduled rejection wrote raw-only marker")
			saved, err := m.settings()
			require.NoError(t, err, "scheduled rejection attempt")
			require.Equal(t, now.Format(time.DateOnly), saved.AttemptDate, "scheduled rejection attempt: %+v", saved)
		})
	}
}

func TestPackageDefaultMalformedOpenWrtFirmwareStaysFailClosed(t *testing.T) {
	m, body := packageMigrationWorkerFixture(t, "openwrt")
	writeTreeFile(t, filepath.Join(m.prefix, "etc/openwrt_release"),
		"DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE=23.05.5\n", 0644)
	stubPackageDefaultInstallers(t)
	mockPackageDefaultRelease(m, body)
	m.Check(context.Background(), true)

	status := m.Status()
	require.True(t, status.Available, "malformed OpenWrt firmware status = %+v", status)
	require.Equal(t, "v0.5.0", status.Latest, "malformed OpenWrt firmware status = %+v", status)
	require.False(t, status.PackageMigrationUnsupported, "malformed OpenWrt firmware status = %+v", status)
	require.False(t, status.PackageMigrationAvailable, "malformed OpenWrt firmware status = %+v", status)
	prefs := status.Preferences
	require.NotNil(t, prefs.MigrateToPackage, "malformed firmware switched raw preference: %+v", prefs)
	require.True(t, *prefs.MigrateToPackage, "malformed firmware switched raw preference: %+v", prefs)
	require.ErrorIs(t, m.Start("v0.5.0", false), ErrMigrationUnavailable, "default update with malformed firmware")
	assertPackageDefaultWorkerAbsent(t, m.prefix, "raw-arguments")
	assertPackageDefaultWorkerAbsent(t, m.prefix, "package-arguments")
	_, exists, err := markerContents(t, m)
	require.NoError(t, err, "malformed firmware changed raw-only marker")
	require.False(t, exists, "malformed firmware changed raw-only marker")
}

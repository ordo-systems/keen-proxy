//go:build linux

package update

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"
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
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				writeTreeFile(t, path, tc.release, 0644)
			}
			m := &Manager{prefix: root, platform: tc.platform, arch: tc.arch}
			if got := m.packageMigrationUnsupported(); got != tc.want {
				t.Fatalf("packageMigrationUnsupported = %t, want %t", got, tc.want)
			}
		})
	}
	t.Run("non_regular_release", func(t *testing.T) {
		root := t.TempDir()
		path := filepath.Join(root, "etc/openwrt_release")
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
		m := &Manager{prefix: root, platform: "openwrt", arch: "arm64"}
		if m.packageMigrationUnsupported() {
			t.Fatal("non-regular OpenWrt release file was treated as deterministic incompatibility")
		}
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
		t.Fatalf("unexpected fixture platform %q", platform)
	}
	if m == nil {
		t.Fatal("fixture installation was not recognized")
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
			if !status.Available || status.Latest != "v0.5.0" || status.PackageManaged ||
				!status.PackageMigrationUnsupported || status.PackageMigrationAvailable {
				t.Fatalf("unsupported platform status = %+v", status)
			}
			if status.Preferences.MigrateToPackage == nil || *status.Preferences.MigrateToPackage {
				t.Fatalf("unsupported platform did not expose effective raw preference: %+v", status.Preferences)
			}
			marker, exists, err := markerContents(t, m)
			if err != nil || exists {
				t.Fatalf("status created raw-only marker: %q %t %v", marker, exists, err)
			}

			if err := m.MigrateToPackage("v0.5.0"); !errors.Is(err, ErrMigrationUnavailable) {
				t.Fatalf("explicit migration on unsupported platform = %v, want ErrMigrationUnavailable", err)
			}
			if err := m.Install("v0.5.0", false, preferenceBool(true)); !errors.Is(err, ErrMigrationUnavailable) {
				t.Fatalf("explicit migration install on unsupported platform = %v, want ErrMigrationUnavailable", err)
			}
			assertPackageDefaultWorkerAbsent(t, m.prefix, "raw-arguments")
			assertPackageDefaultWorkerAbsent(t, m.prefix, "package-arguments")
			if _, exists, err := markerContents(t, m); err != nil || exists {
				t.Fatalf("explicit migration rejection changed raw-only marker: %t %v", exists, err)
			}

			if err := m.Start("v0.5.0", false); err != nil {
				t.Fatalf("default manual update on unsupported platform: %v", err)
			}
			awaitWorkerResult(t, m, "success", "v0.5.0")
			const wantRaw = "--version\nv0.5.0\n--expect-current\nv0.4.0\n--expect-variant\nfull\n--no-pkg-install\n"
			root := m.prefix
			if got := readPackageDefaultWorkerArgs(t, root, "raw-arguments"); got != wantRaw {
				t.Fatalf("manual raw arguments = %q, want %q", got, wantRaw)
			}
			assertPackageDefaultWorkerAbsent(t, root, "package-arguments")
			if _, exists, err := markerContents(t, m); err != nil || exists {
				t.Fatalf("manual raw update wrote raw-only marker: %t %v", exists, err)
			}

			if err := os.Remove(filepath.Join(m.dir, "job")); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(root, "raw-arguments")); err != nil {
				t.Fatal(err)
			}
			if err := m.SetPreferences(Preferences{Enabled: true, Time: "04:30"}); err != nil {
				t.Fatal(err)
			}
			now := time.Date(2026, 12, 14, 4, 30, 0, 0, time.Local)
			if m.scheduled(context.Background(), func() time.Time { return now }) {
				t.Fatal("unsupported scheduled raw update requested a busy retry")
			}
			awaitWorkerResult(t, m, "success", "v0.5.0")
			if got := readPackageDefaultWorkerArgs(t, root, "raw-arguments"); got != wantRaw {
				t.Fatalf("scheduled raw arguments = %q, want %q", got, wantRaw)
			}
			assertPackageDefaultWorkerAbsent(t, root, "package-arguments")
			if _, exists, err := markerContents(t, m); err != nil || exists {
				t.Fatalf("scheduled raw update wrote raw-only marker: %t %v", exists, err)
			}
			if saved, err := m.settings(); err != nil || saved.AttemptDate != now.Format(time.DateOnly) {
				t.Fatalf("scheduled raw attempt = %+v, %v", saved, err)
			}
			if got := m.Status().Preferences; got.MigrateToPackage == nil || *got.MigrateToPackage {
				t.Fatalf("scheduled raw update changed effective preference: %+v", got)
			}

			if err := m.SetPreferences(Preferences{Enabled: false, Time: "04:00", MigrateToPackage: preferenceBool(false)}); err != nil {
				t.Fatalf("explicit opt-out on unsupported platform: %v", err)
			}
			if marker, exists, err := markerContents(t, m); err != nil || !exists || marker != "1\n" {
				t.Fatalf("explicit opt-out marker = %q %t %v", marker, exists, err)
			}
			if err := m.SetPreferences(Preferences{Enabled: false, Time: "04:00", MigrateToPackage: preferenceBool(true)}); err != nil {
				t.Fatalf("opt-out removal on unsupported platform: %v", err)
			}
			if _, exists, err := markerContents(t, m); err != nil || exists {
				t.Fatalf("opt-out removal left marker: %t %v", exists, err)
			}
			if got := m.Status().Preferences; got.MigrateToPackage == nil || *got.MigrateToPackage {
				t.Fatalf("effective preference changed after marker removal: %+v", got)
			}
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
			if !status.Available || status.Latest != "v0.5.0" || status.PackageMigrationUnsupported ||
				status.PackageMigrationAvailable || status.PackageManaged {
				t.Fatalf("supported platform missing package assets status = %+v", status)
			}
			if prefs := status.Preferences; prefs.MigrateToPackage == nil || !*prefs.MigrateToPackage {
				t.Fatalf("supported platform switched raw preference because package assets are missing: %+v", prefs)
			}
			if _, exists, err := markerContents(t, m); err != nil || exists {
				t.Fatalf("status wrote raw-only marker: %t %v", exists, err)
			}
			if err := m.Start("v0.5.0", false); !errors.Is(err, ErrMigrationUnavailable) {
				t.Fatalf("default update without package assets = %v, want ErrMigrationUnavailable", err)
			}
			if err := m.MigrateToPackage("v0.5.0"); !errors.Is(err, ErrMigrationUnavailable) {
				t.Fatalf("explicit migration without package assets = %v, want ErrMigrationUnavailable", err)
			}
			if err := m.SetPreferences(Preferences{Enabled: true, Time: "04:30"}); err != nil {
				t.Fatal(err)
			}
			now := time.Date(2026, 12, 14, 4, 30, 0, 0, time.Local)
			if m.scheduled(context.Background(), func() time.Time { return now }) {
				t.Fatal("scheduled update without package assets requested a busy retry")
			}
			assertPackageDefaultWorkerAbsent(t, root, "raw-arguments")
			assertPackageDefaultWorkerAbsent(t, root, "package-arguments")
			assertPackageDefaultWorkerAbsent(t, m.dir, "job")
			if _, exists, err := markerContents(t, m); err != nil || exists {
				t.Fatalf("scheduled rejection wrote raw-only marker: %t %v", exists, err)
			}
			if saved, err := m.settings(); err != nil || saved.AttemptDate != now.Format(time.DateOnly) {
				t.Fatalf("scheduled rejection attempt = %+v, %v", saved, err)
			}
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
	if !status.Available || status.Latest != "v0.5.0" || status.PackageMigrationUnsupported ||
		status.PackageMigrationAvailable {
		t.Fatalf("malformed OpenWrt firmware status = %+v", status)
	}
	if prefs := status.Preferences; prefs.MigrateToPackage == nil || !*prefs.MigrateToPackage {
		t.Fatalf("malformed firmware switched raw preference: %+v", prefs)
	}
	if err := m.Start("v0.5.0", false); !errors.Is(err, ErrMigrationUnavailable) {
		t.Fatalf("default update with malformed firmware = %v, want ErrMigrationUnavailable", err)
	}
	assertPackageDefaultWorkerAbsent(t, m.prefix, "raw-arguments")
	assertPackageDefaultWorkerAbsent(t, m.prefix, "package-arguments")
	if _, exists, err := markerContents(t, m); err != nil || exists {
		t.Fatalf("malformed firmware changed raw-only marker: %t %v", exists, err)
	}
}

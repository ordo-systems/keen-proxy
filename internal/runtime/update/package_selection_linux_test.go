//go:build linux

package update

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPackageSigningAssetOrdinarySelection(t *testing.T) {
	tests := []struct {
		name, platform, arch, firmware string
		managers                       []string
		want                           string
	}{
		{"entware_opkg", "entware", "arm64", "", []string{"bin/opkg"}, "keenproxy.pem"},
		{"entware_without_opkg", "entware", "arm64", "", nil, ""},
		{"entware_386", "entware", "386", "", []string{"bin/opkg"}, ""},
		{"openwrt_25_12_apk", "openwrt", "arm64", "25.12.0", []string{"usr/bin/apk"}, "keenproxy.pem"},
		{"openwrt_25_12_apk_fallback", "openwrt", "arm64", "25.12.0", []string{"sbin/apk"}, "keenproxy.pem"},
		{"openwrt_25_12_both_managers", "openwrt", "arm64", "25.12.0", []string{"usr/bin/apk", "bin/opkg"}, "keenproxy.pem"},
		{"openwrt_25_12_opkg_only", "openwrt", "arm64", "25.12.0", []string{"bin/opkg"}, ""},
		{"openwrt_24_10_opkg", "openwrt", "arm64", "24.10.5", []string{"bin/opkg"}, "keenproxy.pub"},
		{"openwrt_24_10_both_managers", "openwrt", "arm64", "24.10.5", []string{"usr/bin/apk", "bin/opkg"}, "keenproxy.pub"},
		{"openwrt_23_05_opkg", "openwrt", "arm64", "23.05.5", []string{"bin/opkg"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			write := func(name, contents string, mode os.FileMode) {
				t.Helper()
				path := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				writeTreeFile(t, path, contents, mode)
			}
			m := &Manager{
				prefix:   root,
				metadata: filepath.Join(root, "fixture/metadata"),
				shell:    filepath.Join(root, "fixture/shell"),
				platform: tt.platform,
				arch:     tt.arch,
			}
			write("etc/keenproxy/config.yaml", "mode: redirect\n", 0600)
			write("fixture/metadata", "current v0.4.0\nvariant full\n", 0600)
			// Executable fixtures are inert empty or comment-only files, never run.
			write("fixture/shell", "", 0700)
			switch tt.platform {
			case "entware":
				write("bin/keenproxy", "", 0700)
				write("etc/init.d/rc.unslung", "", 0700)
				write("etc/init.d/S99keenproxy", "# KeenProxy Entware service\n# KEENPROXY_SERVICE_LOCK_TOKEN\n", 0700)
			case "openwrt":
				write("usr/bin/keenproxy", "", 0700)
				write("etc/init.d/keenproxy", "# KeenProxy OpenWrt service\n# KEENPROXY_SERVICE_LOCK_TOKEN\n", 0700)
				write("etc/openwrt_release", "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='"+tt.firmware+"'\n", 0600)
			}
			for _, name := range tt.managers {
				write(name, "", 0700)
			}
			if got := m.packageSigningAsset(); got != tt.want {
				t.Fatalf("package signing asset = %q, want %q", got, tt.want)
			}
		})
	}
}

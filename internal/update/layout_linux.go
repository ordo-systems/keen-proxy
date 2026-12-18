//go:build linux

package update

import (
	"bufio"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// NewManaged enables updates only for a root-owned managed installation.
// An existing Entware installation is selected before native OpenWrt.
func NewManaged(config string, log *slog.Logger) *Manager {
	exe, err := os.Executable()
	if err != nil || os.Geteuid() != 0 {
		return nil
	}
	return newManagedAt("/opt", "/", exe, config, runtime.GOARCH, log)
}

func newManagedAt(entwarePrefix, nativeRoot, exe, config, goarch string, log *slog.Logger) *Manager {
	if m := newEntware(entwarePrefix, exe, config, goarch, log); m != nil {
		return m
	}
	return newOpenWrt(nativeRoot, exe, config, goarch, log)
}

func newEntware(prefix, exe, config, goarch string, log *slog.Logger) *Manager {
	arch, ok := releaseArch(goarch)
	if !ok || !managedPaths(prefix, exe, config) {
		return nil
	}
	return newManager(filepath.Join(prefix, "share/keenproxy/release"), filepath.Join(prefix, "var/lib/keenproxy/updates"),
		prefix, filepath.Join(prefix, "bin/sh"), arch, "entware", log)
}

func newOpenWrt(root, exe, config, goarch string, log *slog.Logger) *Manager {
	arch, ok := releaseArch(goarch)
	if !ok || !openWrtPaths(root, exe, config) {
		return nil
	}
	return newManager(filepath.Join(root, "usr/share/keenproxy/release"), filepath.Join(root, "usr/share/keenproxy/updates"),
		root, filepath.Join(root, "bin/sh"), arch, "openwrt", log)
}

func releaseArch(goarch string) (string, bool) {
	switch goarch {
	case "amd64", "386", "arm64", "mipsle":
		return goarch, true
	case "arm":
		return "armv5", true
	case "mips":
		return "mipsbe", true
	default:
		return "", false
	}
}

func newManager(metadata, dir, prefix, shell, arch, platform string, log *slog.Logger) *Manager {
	if err := os.MkdirAll(dir, 0700); err != nil {
		log.Warn("could not prepare update state", "err", err)
		return nil
	}
	m := &Manager{
		metadata: metadata, dir: dir, arch: arch, platform: platform, log: log,
		prefix: prefix, shell: shell,
		client: &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
	}
	m.start = m.launch
	return m
}

func managedPaths(prefix, exe, config string) bool {
	if config != filepath.Join(prefix, "etc/keenproxy/config.yaml") {
		return false
	}
	expected, err := filepath.EvalSymlinks(filepath.Join(prefix, "bin/keenproxy"))
	if err != nil || exe != expected {
		return false
	}
	return regularFile(filepath.Join(prefix, "etc/init.d/S99keenproxy"), true)
}

func openWrtPaths(root, exe, config string) bool {
	if config != filepath.Join(root, "etc/keenproxy/config.yaml") {
		return false
	}
	expected, err := filepath.EvalSymlinks(filepath.Join(root, "usr/bin/keenproxy"))
	if err != nil || exe != expected {
		return false
	}
	service := filepath.Join(root, "etc/init.d/keenproxy")
	release := filepath.Join(root, "etc/openwrt_release")
	if !regularFile(service, true) || !hasExactLine(service, "# KeenProxy OpenWrt service") {
		return false
	}
	if !regularFile(release, false) || !openWrtIdentity(release) {
		return false
	}
	return regularFile(filepath.Join(root, "sbin/procd"), true) &&
		regularFile(filepath.Join(root, "etc/rc.common"), true)
}

func regularFile(path string, executable bool) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	return !executable || info.Mode().Perm()&0100 != 0
}

// packageSigningAsset mirrors the installer's local manager selection. Manager
// presence is only a preflight: the signed feed and candidate still need validation.
func (m *Manager) packageSigningAsset() string {
	config, err := os.Lstat(filepath.Join(m.prefix, "etc/keenproxy/config.yaml"))
	if err != nil || !config.Mode().IsRegular() || config.Size() == 0 ||
		!regularFile(m.metadata, false) || !executableFile(m.shell) {
		return ""
	}
	switch m.platform {
	case "entware":
		return m.entwarePackageSigningAsset()
	case "openwrt":
		return m.openWrtPackageSigningAsset()
	}
	return ""
}

func (m *Manager) entwarePackageSigningAsset() string {
	service := filepath.Join(m.prefix, "etc/init.d/S99keenproxy")
	if m.arch != "386" && regularFile(filepath.Join(m.prefix, "bin/keenproxy"), true) &&
		migrationController(service, "# KeenProxy Entware service") &&
		executableFile(filepath.Join(m.prefix, "etc/init.d/rc.unslung")) &&
		regularFile(filepath.Join(m.prefix, "bin/opkg"), true) {
		return "keenproxy.pem"
	}
	return ""
}

func (m *Manager) openWrtPackageSigningAsset() string {
	service := filepath.Join(m.prefix, "etc/init.d/keenproxy")
	if !regularFile(filepath.Join(m.prefix, "usr/bin/keenproxy"), true) ||
		!migrationController(service, "# KeenProxy OpenWrt service") {
		return ""
	}
	release := filepath.Join(m.prefix, "etc/openwrt_release")
	if hasOpenWrtAPK(m.prefix) && openWrtFirmware(release, "25.12") {
		return "keenproxy.pem"
	}
	if regularFile(filepath.Join(m.prefix, "bin/opkg"), true) && openWrtFirmware(release, "24.10") {
		return "keenproxy.pub"
	}
	return ""
}

// The /sbin fallback must not resolve through a linked executable or directory.
func hasOpenWrtAPK(root string) bool {
	if regularFile(filepath.Join(root, "usr/bin/apk"), true) {
		return true
	}
	dir := filepath.Join(root, "sbin")
	info, err := os.Lstat(dir)
	return err == nil && info.IsDir() && regularFile(filepath.Join(dir, "apk"), true)
}

// Only controllers that serialize service operations with the installer can be handed off.
func migrationController(path, marker string) bool {
	return regularFile(path, true) && hasExactLine(path, marker) && fileHasLine(path, func(line string) bool {
		return strings.Contains(line, "KEENPROXY_SERVICE_LOCK_TOKEN")
	})
}

func openWrtFirmware(path, series string) bool {
	return regularFile(path, false) && fileHasLine(path, func(line string) bool {
		version, ok := strings.CutPrefix(line, "DISTRIB_RELEASE=")
		if !ok || len(version) < 2 || (version[0] != '\'' && version[0] != '"') || version[0] != version[len(version)-1] {
			return false
		}
		version = version[1 : len(version)-1]
		return version == series || strings.HasPrefix(version, series+".")
	})
}

func executableFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0100 != 0
}

func openWrtIdentity(path string) bool {
	return hasExactLine(path, "DISTRIB_ID='OpenWrt'") || hasExactLine(path, `DISTRIB_ID="OpenWrt"`)
}

func hasExactLine(path, want string) bool {
	return fileHasLine(path, func(line string) bool { return line == want })
}

func fileHasLine(path string, match func(string) bool) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	scan := bufio.NewScanner(io.LimitReader(f, 1<<16))
	for scan.Scan() {
		if match(scan.Text()) {
			return true
		}
	}
	return false
}

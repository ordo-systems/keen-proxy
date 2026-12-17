//go:build linux

package update

import (
	"bufio"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/ordo-systems/keen-proxy/tools"
	"golang.org/x/sys/unix"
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

func (m *Manager) lock(mode int) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(m.dir, "job.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), mode|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, err
	}
	return f, nil
}

// WithoutInstall excludes detached workers and external package transactions.
// A nil manager represents an installation without managed updates.
func (m *Manager) WithoutInstall(action func() error) error {
	if m == nil {
		return action()
	}
	lock, err := m.lock(unix.LOCK_SH)
	if err != nil {
		return err
	}
	defer lock.Close()
	if m.packageTransactionPending() {
		return ErrBusy
	}
	return action()
}

func (m *Manager) job() *Job {
	// If we can take the lock, no installer can change the state while we read it.
	f, lockErr := m.lock(unix.LOCK_SH)
	if f != nil {
		defer f.Close()
	}
	b, err := os.ReadFile(filepath.Join(m.dir, "job"))
	if err != nil {
		return nil
	}
	state, target, ok := strings.Cut(strings.TrimSpace(string(b)), " ")
	if !ok || !stable.MatchString(target) {
		return nil
	}
	switch state {
	case "running":
		if !errors.Is(lockErr, ErrBusy) {
			state = "failed"
		}
	case "success", "failed":
	default:
		return nil
	}
	return &Job{State: state, Target: target}
}

// The outer shell retains the lock while its installer child closes descriptor
// three. The new daemon must never inherit the lock from the installer.
const worker = `
umask 077
shell=$1
job=$2
target=$3
shift 3
if "$shell" -s -- "$@" 3>&-; then
    result=success
else
    result=failed
fi
tmp="$job.$$"
printf '%s %s\n' "$result" "$target" > "$tmp" && mv -f "$tmp" "$job"
`

func (m *Manager) launch(current installState, target releaseIdentity) error {
	return m.startWorker(current, target, tools.Bootstrap, false)
}

func (m *Manager) launchPackage(current installState, target releaseIdentity) error {
	return m.startWorker(current, target, tools.PackageInstall, true)
}

func (m *Manager) startWorker(current installState, target releaseIdentity, installer []byte, migrate bool) error {
	lock, err := m.lock(unix.LOCK_EX)
	if err != nil {
		return err
	}
	defer lock.Close()
	if _, _, blocked := m.packageState(); blocked != nil {
		return blocked
	}
	if migrate && (!m.canMigrate() || m.installed() != current) {
		return ErrMigrationUnavailable
	}
	f, err := installerInput(m.dir, installer)
	if err != nil {
		return err
	}
	defer f.Close()
	log, err := os.OpenFile(filepath.Join(m.dir, "installer.log"), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	defer log.Close()
	args := []string{"-c", worker, "keenproxy-update", m.shell, filepath.Join(m.dir, "job"), target.tag}
	if migrate {
		args = append(args, "--migrate")
	}
	args = append(args, "--version", target.tag, "--expect-current", current.Current, "--expect-variant", current.Variant)
	if !migrate {
		args = append(args, "--no-pkg-install")
	}
	if target.variant == "lite" {
		args = append(args, "--lite")
	}
	cmd := exec.Command(m.shell, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = f, log, log
	cmd.ExtraFiles = []*os.File{lock}
	cmd.Env = workerEnv(os.Environ(), m.platform, m.prefix)

	if err := writePrivate(m.dir, "job", []byte("running "+target.tag+"\n")); err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		_ = writePrivate(m.dir, "job", []byte("failed "+target.tag+"\n"))
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

func installerInput(dir string, script []byte) (*os.File, error) {
	f, err := os.CreateTemp(dir, ".installer-")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(script); err != nil {
		f.Close()
		return nil, err
	}
	if _, err := f.Seek(0, 0); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func workerEnv(base []string, platform, prefix string) []string {
	env := make([]string, 0, len(base)+2)
	for _, entry := range base {
		if strings.HasPrefix(entry, "KEENPROXY_PLATFORM=") || strings.HasPrefix(entry, "KEENPROXY_PREFIX=") {
			continue
		}
		env = append(env, entry)
	}
	if platform != "" {
		env = append(env, "KEENPROXY_PLATFORM="+platform)
	}
	return append(env, "KEENPROXY_PREFIX="+prefix)
}

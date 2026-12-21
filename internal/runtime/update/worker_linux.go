//go:build linux

package update

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/ordo-systems/keen-proxy/tools"
	"golang.org/x/sys/unix"
)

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
	return m.startWorkerMode(current, target, tools.Bootstrap, workerRaw)
}

func (m *Manager) launchMigration(current installState, target releaseIdentity) error {
	return m.startWorkerMode(current, target, tools.PackageInstall, workerMigratePreferred)
}

func (m *Manager) launchMigrationOverride(current installState, target releaseIdentity) error {
	return m.startWorkerMode(current, target, tools.PackageInstall, workerMigrateExplicit)
}

func (m *Manager) launchUpgrade(current installState, target releaseIdentity) error {
	return m.startWorkerMode(current, target, tools.PackageInstall, workerUpgrade)
}

func (m *Manager) startWorker(current installState, target releaseIdentity, installer []byte, migrate bool) error {
	mode := workerRaw
	if migrate {
		mode = workerMigratePreferred
	}
	return m.startWorkerMode(current, target, installer, mode)
}

func (m *Manager) startWorkerMode(current installState, target releaseIdentity, installer []byte, mode workerMode) error {
	lock, err := m.lock(unix.LOCK_EX)
	if err != nil {
		return err
	}
	defer lock.Close()
	managed, _, blocked := m.packageState()
	if blocked != nil {
		return blocked
	}
	rawOnly, err := m.rawOnlyState()
	if err != nil {
		return err
	}
	switch mode {
	case workerRaw:
		if managed {
			return ErrPackageManaged
		}
	case workerMigratePreferred:
		if managed || rawOnly || !m.canMigrate() || m.installed() != current {
			return ErrMigrationUnavailable
		}
		if m.entwarePrereqsApplicable() && !m.EntwarePrereqs(context.Background()).Ready {
			return fmt.Errorf("%w: entware prerequisites not ready", ErrMigrationUnavailable)
		}
		if target.variant != current.Variant || target.tag != m.candidate(current, false) {
			return ErrTarget
		}
	case workerMigrateExplicit:
		if managed || !m.canMigrate() || m.installed() != current {
			return ErrMigrationUnavailable
		}
		if m.entwarePrereqsApplicable() && !m.EntwarePrereqs(context.Background()).Ready {
			return fmt.Errorf("%w: entware prerequisites not ready", ErrMigrationUnavailable)
		}
		if target.variant != current.Variant || target.tag != m.candidate(current, false) {
			return ErrTarget
		}
	case workerUpgrade:
		if !managed {
			return ErrUnavailable
		}
		if target.variant != current.Variant || m.installed() != current ||
			target.tag != m.candidate(current, true) {
			return ErrTarget
		}
	default:
		return ErrUnavailable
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
	switch mode {
	case workerMigratePreferred, workerMigrateExplicit:
		args = append(args, "--migrate")
	case workerUpgrade:
		args = append(args, "--upgrade")
	}
	args = append(args, "--version", target.tag, "--expect-current", current.Current, "--expect-variant", current.Variant)
	if mode == workerRaw {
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

// InstallerLog reads a bounded, sanitized tail of the updater worker's installer.log.
func (m *Manager) InstallerLog() (InstallerLog, error) {
	if m == nil || m.dir == "" {
		return InstallerLog{}, nil
	}
	path := filepath.Join(m.dir, "installer.log")
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return InstallerLog{}, nil
		}
		return InstallerLog{}, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return InstallerLog{}, err
	}
	if !info.Mode().IsRegular() {
		return InstallerLog{}, errors.New("installer log is not a regular file")
	}

	var truncated bool
	if size := info.Size(); size > maxInstallerLogBytes {
		if _, err := f.Seek(size-maxInstallerLogBytes, io.SeekStart); err != nil {
			return InstallerLog{}, err
		}
		truncated = true
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxInstallerLogBytes))
	if err != nil {
		return InstallerLog{}, err
	}
	if truncated {
		if idx := bytes.IndexByte(raw, '\n'); idx >= 0 && idx+1 < len(raw) {
			raw = raw[idx+1:]
		}
	}
	return InstallerLog{
		Available: true,
		Content:   sanitizeInstallerLog(raw),
		Truncated: truncated,
	}, nil
}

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
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	wgetVersionTimeout    = 2 * time.Second
	wgetVersionMaxOutput  = 8 * 1024
	opkgMaxConfigBytes    = 256 * 1024
	opkgScanMaxLineBytes  = 4 * 1024
	opkgScanTailOverlap   = 64
	opkgSubprocessWaitCap = 5 * time.Second
)

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	orig := len(p)
	if remain := b.limit - b.buf.Len(); remain > 0 {
		if len(p) > remain {
			p = p[:remain]
		}
		_, _ = b.buf.Write(p)
	}
	return orig, nil
}

// opkgOutputScanner inspects the full opkg stdout/stderr stream incrementally
// for known failure diagnostics without retaining arbitrary command output.
type opkgOutputScanner struct {
	line      []byte
	sigFailed bool
	locked    bool
}

func (s *opkgOutputScanner) Write(p []byte) (int, error) {
	orig := len(p)
	for len(p) > 0 {
		nl := bytes.IndexByte(p, '\n')
		if nl >= 0 {
			s.appendAndCheck(p[:nl], true)
			p = p[nl+1:]
			continue
		}
		s.appendAndCheck(p, false)
		break
	}
	return orig, nil
}

func (s *opkgOutputScanner) Flush() {
	if len(s.line) > 0 {
		s.checkLine(string(s.line))
		s.line = s.line[:0]
	}
}

func (s *opkgOutputScanner) appendAndCheck(chunk []byte, complete bool) {
	if len(chunk) > 0 {
		s.line = append(s.line, chunk...)
	}
	if complete {
		s.checkLine(string(s.line))
		s.line = s.line[:0]
		return
	}
	if len(s.line) > opkgScanMaxLineBytes {
		s.checkLine(string(s.line))
		// Keep a short overlap so patterns split across buffer flushes still match.
		if len(s.line) > opkgScanTailOverlap {
			copy(s.line[:opkgScanTailOverlap], s.line[len(s.line)-opkgScanTailOverlap:])
			s.line = s.line[:opkgScanTailOverlap]
		}
	}
}

func (s *opkgOutputScanner) checkLine(line string) {
	if !s.sigFailed && (strings.Contains(line, "Signature check failed") ||
		strings.Contains(line, "Remove wrong Signature file") ||
		strings.Contains(line, "Failed to decode signature")) {
		s.sigFailed = true
	}
	if !s.locked && (strings.Contains(line, "Could not lock") || strings.Contains(line, "lockf")) {
		s.locked = true
	}
}

func (m *Manager) entwarePrereqsApplicable() bool {
	return m != nil && m.platform == "entware" && m.arch != "386" && m.prefix != ""
}

// EntwarePrereqs probes the Entware prefix for packages and opkg settings
// required by package-based updates.
func (m *Manager) EntwarePrereqs(ctx context.Context) EntwarePrereqs {
	if !m.entwarePrereqsApplicable() {
		return nonApplicableEntwarePrereqs()
	}
	if ctx == nil {
		ctx = context.Background()
	}

	packages := make([]EntwarePackageStatus, 0, len(entwarePrereqPackages))
	hasMissing := false
	for _, name := range entwarePrereqPackages {
		installed := m.probeEntwarePrereq(ctx, name)
		if !installed {
			hasMissing = true
		}
		packages = append(packages, EntwarePackageStatus{
			Name:      name,
			Installed: installed,
		})
	}

	opkgAvailable := regularFile(filepath.Join(m.prefix, "bin/opkg"), true)
	configIssues, configUnreadable := scanEntwareOpkgConfig(m.prefix)
	configOK := !configUnreadable && len(configIssues) == 0
	ready := opkgAvailable && configOK && !hasMissing
	canInstall := opkgAvailable && configOK && hasMissing

	return EntwarePrereqs{
		Applicable:       true,
		Ready:            ready,
		CanInstall:       canInstall,
		OpkgAvailable:    opkgAvailable,
		ConfigUnreadable: configUnreadable,
		Packages:         packages,
		ConfigIssues:     configIssues,
	}
}

// InstallEntwarePrereqs runs opkg update and installs any missing packages from
// the fixed Entware prerequisites allowlist under the exclusive update lock.
func (m *Manager) InstallEntwarePrereqs(ctx context.Context) (EntwarePrereqs, error) {
	if !m.entwarePrereqsApplicable() {
		return nonApplicableEntwarePrereqs(), ErrEntwarePrereqsUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}

	lock, err := m.lock(unix.LOCK_EX)
	if err != nil {
		return m.EntwarePrereqs(ctx), err
	}
	defer lock.Close()

	if m.packageTransactionPending() {
		return m.EntwarePrereqs(ctx), ErrBusy
	}

	status := m.EntwarePrereqs(ctx)
	if !status.OpkgAvailable || status.ConfigUnreadable || len(status.ConfigIssues) > 0 {
		return status, ErrEntwarePrereqsUnavailable
	}

	installed := make(map[string]bool, len(status.Packages))
	for _, pkg := range status.Packages {
		installed[pkg.Name] = pkg.Installed
	}
	missing := make([]string, 0, len(entwarePrereqPackages))
	for _, name := range entwarePrereqPackages {
		if !installed[name] {
			missing = append(missing, name)
		}
	}
	if len(missing) == 0 {
		return status, nil
	}

	opkg := filepath.Join(m.prefix, "bin/opkg")
	env := []string{
		"PATH=" + filepath.Join(m.prefix, "bin") + ":" + filepath.Join(m.prefix, "sbin") + ":/usr/bin:/usr/sbin:/bin:/sbin",
		"LC_ALL=C",
	}

	updateScan, err := runOpkgCommand(ctx, opkg, env, "update")
	if updateScan.sigFailed {
		if m.log != nil {
			m.log.Warn("entware prerequisite opkg update failed", "reason", "signature_check_failed", "packages", missing)
		}
		return m.EntwarePrereqs(ctx), errors.New("opkg update reported a signature verification failure")
	}
	if err != nil {
		reason, msg := classifyOpkgFailure("update", ctx, err, updateScan)
		if m.log != nil {
			m.log.Warn("entware prerequisite opkg update failed", "reason", reason, "packages", missing)
		}
		return m.EntwarePrereqs(ctx), errors.New(msg)
	}

	installArgs := append([]string{"install"}, missing...)
	if installScan, err := runOpkgCommand(ctx, opkg, env, installArgs...); err != nil {
		reason, msg := classifyOpkgFailure("install", ctx, err, installScan)
		if m.log != nil {
			m.log.Warn("entware prerequisite opkg install failed", "reason", reason, "packages", missing)
		}
		return m.EntwarePrereqs(ctx), errors.New(msg)
	}

	if m.log != nil {
		m.log.Info("entware prerequisites installed", "packages", missing)
	}
	return m.EntwarePrereqs(ctx), nil
}

func (m *Manager) probeEntwarePrereq(ctx context.Context, name string) bool {
	switch name {
	case "openssl-util":
		return statExecutableFile(filepath.Join(m.prefix, "bin/openssl"))
	case "wget-ssl":
		return probeWgetSSL(ctx, filepath.Join(m.prefix, "bin/wget"))
	case "ca-bundle":
		info, err := os.Lstat(filepath.Join(m.prefix, "etc/ssl/certs/ca-certificates.crt"))
		return err == nil && info.Mode().IsRegular() && info.Size() > 0
	case "curl":
		return statExecutableFile(filepath.Join(m.prefix, "bin/curl"))
	default:
		return false
	}
}

func statExecutableFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0
}

func configureProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = opkgSubprocessWaitCap
}

func probeWgetSSL(ctx context.Context, path string) bool {
	if !statExecutableFile(path) {
		return false
	}
	probeCtx, cancel := context.WithTimeout(ctx, wgetVersionTimeout)
	defer cancel()
	cmd := exec.CommandContext(probeCtx, path, "--version")
	cmd.Env = []string{"LC_ALL=C"}
	cmd.Stdin = nil
	configureProcessGroup(cmd)
	out := &limitedBuffer{limit: wgetVersionMaxOutput}
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return false
	}
	return strings.Contains(out.buf.String(), "+https")
}

func scanEntwareOpkgConfig(prefix string) ([]string, bool) {
	found := make(map[string]struct{})
	unreadable := false

	if !scanOpkgConfigFile(filepath.Join(prefix, "etc/opkg.conf"), found) {
		unreadable = true
	}

	dirPath := filepath.Join(prefix, "etc/opkg")
	dirInfo, err := os.Lstat(dirPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			unreadable = true
		}
	} else if !dirInfo.IsDir() {
		unreadable = true
	} else {
		entries, err := os.ReadDir(dirPath)
		if err != nil {
			unreadable = true
		} else {
			for _, entry := range entries {
				if !strings.HasSuffix(entry.Name(), ".conf") {
					continue
				}
				if !scanOpkgConfigFile(filepath.Join(dirPath, entry.Name()), found) {
					unreadable = true
				}
			}
		}
	}

	issues := make([]string, 0, len(found))
	for name := range found {
		issues = append(issues, name)
	}
	sort.Strings(issues)
	return issues, unreadable
}

func scanOpkgConfigFile(path string, found map[string]struct{}) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > opkgMaxConfigBytes {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, opkgMaxConfigBytes+1))
	if err != nil || len(raw) > opkgMaxConfigBytes {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "option" {
			continue
		}
		switch fields[1] {
		case "force_checksum", "no_check_certificate", "offline_root":
			found[fields[1]] = struct{}{}
		}
	}
	return true
}

func runOpkgCommand(ctx context.Context, opkg string, env []string, args ...string) (*opkgOutputScanner, error) {
	cmd := exec.CommandContext(ctx, opkg, args...)
	cmd.Env = env
	cmd.Stdin = nil
	configureProcessGroup(cmd)
	scan := &opkgOutputScanner{}
	cmd.Stdout = scan
	cmd.Stderr = scan
	err := cmd.Run()
	scan.Flush()
	return scan, err
}

func classifyOpkgFailure(action string, ctx context.Context, err error, scan *opkgOutputScanner) (reason, msg string) {
	if action == "update" && scan != nil && scan.sigFailed {
		return "signature_check_failed", "opkg update reported a signature verification failure"
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return "timeout", fmt.Sprintf("opkg %s timed out", action)
	}
	if scan != nil && scan.locked {
		return "locked", "opkg is locked by another process"
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return "exit_error", fmt.Sprintf("opkg %s failed (exit %d)", action, exitErr.ExitCode())
	}
	return "exec_error", fmt.Sprintf("opkg %s failed", action)
}

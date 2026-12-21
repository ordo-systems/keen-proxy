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
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	wgetVersionTimeout    = 2 * time.Second
	wgetVersionMaxOutput  = 8 * 1024
	busyboxListMaxOutput  = 64 * 1024
	opkgMaxConfigBytes    = 256 * 1024
	opkgScanMaxLineBytes  = 4 * 1024
	opkgScanTailOverlap   = 64
	opkgSubprocessWaitCap = 5 * time.Second
	opkgGroupPollInterval = 25 * time.Millisecond
)

// entwarePrereqPackages is the fixed allowlist of Entware packages checked and
// installed for package-based updates.
var entwarePrereqPackages = [...]string{"openssl-util", "wget-ssl", "ca-bundle", "curl", "flock"}

// Per-phase opkg timeouts and graceful shutdown window. Kept as package vars so
// unit tests can exercise timeout and signal escalation paths deterministically.
var (
	opkgUpdateTimeout  = 2 * time.Minute
	opkgInstallTimeout = 5 * time.Minute
	opkgTermGrace      = 10 * time.Second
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

	updateCtx, cancelUpdate := context.WithTimeout(ctx, opkgUpdateTimeout)
	defer cancelUpdate()
	updateScan, err := runOpkgCommand(updateCtx, opkg, env, "update")
	if updateScan.sigFailed {
		if m.log != nil {
			m.log.Warn("entware prerequisite opkg update failed", "reason", "signature_check_failed", "packages", missing)
		}
		return m.EntwarePrereqs(ctx), errors.New("opkg update reported a signature verification failure")
	}
	if err != nil {
		reason, msg := classifyOpkgFailure(updateCtx, "update", err, updateScan)
		if m.log != nil {
			m.log.Warn("entware prerequisite opkg update failed", "reason", reason, "packages", missing)
		}
		return m.EntwarePrereqs(ctx), errors.New(msg)
	}

	installCtx, cancelInstall := context.WithTimeout(ctx, opkgInstallTimeout)
	defer cancelInstall()
	installArgs := append([]string{"install"}, missing...)
	if installScan, err := runOpkgCommand(installCtx, opkg, env, installArgs...); err != nil {
		reason, msg := classifyOpkgFailure(installCtx, "install", err, installScan)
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
	case "flock":
		return probeFlock(ctx, m.prefix)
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

func flockSearchDirs(prefix string) []string {
	dirs := []string{
		filepath.Join(prefix, "bin"),
		filepath.Join(prefix, "sbin"),
	}
	if filepath.Clean(prefix) == "/opt" {
		dirs = append(dirs, "/usr/bin", "/usr/sbin", "/bin", "/sbin")
	}
	return dirs
}

func probeFlock(ctx context.Context, prefix string) bool {
	dirs := flockSearchDirs(prefix)
	for _, dir := range dirs {
		if statExecutableFile(filepath.Join(dir, "flock")) {
			return true
		}
	}
	for _, dir := range dirs {
		busybox := filepath.Join(dir, "busybox")
		if statExecutableFile(busybox) {
			return probeBusyBoxFlock(ctx, busybox)
		}
	}
	return false
}

func probeBusyBoxFlock(ctx context.Context, busybox string) bool {
	probeCtx, cancel := context.WithTimeout(ctx, wgetVersionTimeout)
	defer cancel()
	cmd := exec.CommandContext(probeCtx, busybox, "--list")
	cmd.Env = []string{"LC_ALL=C"}
	cmd.Stdin = nil
	configureProcessGroup(cmd)
	out := &limitedBuffer{limit: busyboxListMaxOutput}
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return false
	}
	for _, line := range strings.Split(out.buf.String(), "\n") {
		if strings.TrimSpace(line) == "flock" {
			return true
		}
	}
	return false
}

func scanEntwareOpkgConfig(prefix string) ([]string, bool) {
	found := make(map[string]struct{})
	unreadable := !scanOpkgConfigFile(filepath.Join(prefix, "etc/opkg.conf"), found)

	dirPath := filepath.Join(prefix, "etc/opkg")
	dirInfo, err := os.Lstat(dirPath)
	switch {
	case err != nil:
		if !errors.Is(err, os.ErrNotExist) {
			unreadable = true
		}
	case !dirInfo.IsDir():
		unreadable = true
	default:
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

func waitLeaderNoReap(pid int) error {
	var info unix.Siginfo
	for {
		err := unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return err
	}
}

// pgidHasLiveMembers reports whether /proc shows any non-zombie process still
// in process group pgid. If /proc cannot be read, it fails closed (returns
// true) so timeout cleanup waits the grace window and escalates to SIGKILL.
func pgidHasLiveMembers(pgid int) bool {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return true
	}
	target := strconv.Itoa(pgid)
	for _, entry := range entries {
		name := entry.Name()
		if !isASCIIUnsigned(name) {
			continue
		}
		raw, err := os.ReadFile("/proc/" + name + "/stat")
		if err != nil {
			continue
		}
		if statLineLiveInPGRP(raw, target) {
			return true
		}
	}
	return false
}

func isASCIIUnsigned(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func statLineLiveInPGRP(raw []byte, targetPGRP string) bool {
	idx := bytes.LastIndexByte(raw, ')')
	if idx < 0 || idx+1 >= len(raw) {
		return false
	}
	fields := strings.Fields(string(raw[idx+1:]))
	// After "(comm)", /proc/<pid>/stat fields are: state (0), ppid (1), pgrp (2).
	if len(fields) < 3 {
		return false
	}
	if fields[0] == "Z" || fields[0] == "X" {
		return false
	}
	return fields[2] == targetPGRP
}

func waitOpkgGroup(pgid int, leaderDone, ioDone <-chan struct{}, leaderExited, ioClosed *bool, timeout time.Duration) bool {
	groupDone := func() bool {
		return *leaderExited && *ioClosed && !pgidHasLiveMembers(pgid)
	}
	if groupDone() {
		return true
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	poll := time.NewTicker(opkgGroupPollInterval)
	defer poll.Stop()

	for !groupDone() {
		var leaderCh <-chan struct{}
		if !*leaderExited {
			leaderCh = leaderDone
		}
		var ioCh <-chan struct{}
		if !*ioClosed {
			ioCh = ioDone
		}
		select {
		case <-leaderCh:
			*leaderExited = true
		case <-ioCh:
			*ioClosed = true
		case <-poll.C:
		case <-timer.C:
			return groupDone()
		}
	}
	return true
}

func runOpkgCommand(ctx context.Context, opkg string, env []string, args ...string) (*opkgOutputScanner, error) {
	scan := &opkgOutputScanner{}
	if err := ctx.Err(); err != nil {
		return scan, err
	}

	r, w, err := os.Pipe()
	if err != nil {
		return scan, err
	}

	cmd := exec.Command(opkg, args...)
	cmd.Env = env
	cmd.Stdin = nil
	cmd.Stdout = w
	cmd.Stderr = w
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		_ = w.Close()
		_ = r.Close()
		return scan, err
	}
	// Close the parent's write end so ioDone observes EOF once the process group
	// closes stdout/stderr.
	_ = w.Close()

	pgid := cmd.Process.Pid

	ioDone := make(chan struct{})
	go func() {
		_, _ = io.Copy(scan, r)
		close(ioDone)
	}()

	leaderDone := make(chan struct{})
	go func() {
		_ = waitLeaderNoReap(pgid)
		close(leaderDone)
	}()

	// Wait for both leader exit and stdout/stderr EOF unless ctx expires first.
	// Delay cmd.Wait() until cleanup finishes so the unreaped leader keeps pgid
	// pinned in the kernel and prevents signaling a reused process group.
	leaderExited := false
	ioClosed := false
	timedOut := false
	for !leaderExited || !ioClosed {
		var leaderCh <-chan struct{}
		if !leaderExited {
			leaderCh = leaderDone
		}
		var ioCh <-chan struct{}
		if !ioClosed {
			ioCh = ioDone
		}
		select {
		case <-leaderCh:
			leaderExited = true
		case <-ioCh:
			ioClosed = true
		case <-ctx.Done():
			timedOut = true
		}
		if timedOut {
			break
		}
	}

	if timedOut {
		// Send SIGTERM first so opkg can finish its active write or release its
		// lock, then wait up to opkgTermGrace for the whole group (not just the
		// leader or pipes) to exit before escalating to SIGKILL.
		_ = syscall.Kill(-pgid, syscall.SIGTERM)
		if !waitOpkgGroup(pgid, leaderDone, ioDone, &leaderExited, &ioClosed, opkgTermGrace) {
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
			_ = waitOpkgGroup(pgid, leaderDone, ioDone, &leaderExited, &ioClosed, opkgSubprocessWaitCap)
		}
		if !leaderExited {
			_ = syscall.Kill(pgid, syscall.SIGKILL)
			<-leaderDone
		}
	}

	waitErr := cmd.Wait()
	_ = r.Close()
	<-ioDone
	scan.Flush()
	if timedOut && waitErr == nil {
		return scan, ctx.Err()
	}
	return scan, waitErr
}

func classifyOpkgFailure(ctx context.Context, action string, err error, scan *opkgOutputScanner) (reason, msg string) {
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

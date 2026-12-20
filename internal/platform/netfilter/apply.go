package netfilter

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// Runner executes external commands and permits recording substitutes in tests.
type Runner interface {
	Run(ctx context.Context, stdin string, name string, args ...string) error
}

// ExecRunner executes host commands and preserves stderr in command errors.
type ExecRunner struct{}

// Run executes one firewall command, forwarding optional input and preserving stderr on failure.
func (ExecRunner) Run(ctx context.Context, stdin, name string, args ...string) error {
	_, err := runFirewallCommand(ctx, stdin, name, args, false)
	return err
}

// Capture executes a firewall query and returns its stdout without dropping error diagnostics.
func (ExecRunner) Capture(ctx context.Context, name string, args ...string) ([]byte, error) {
	return runFirewallCommand(ctx, "", name, args, true)
}

func runFirewallCommand(ctx context.Context, stdin, name string, args []string, capture bool) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	// Keep option-parser diagnostics stable across router locales.
	cmd.Env = append(cmd.Environ(), "LC_ALL=C")
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	var stdout *bytes.Buffer
	if capture {
		stdout = new(bytes.Buffer)
		cmd.Stdout = stdout
	}
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			exit.Stderr = stderr.Bytes()
		}
		return nil, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	if stdout == nil {
		return nil, nil
	}
	return stdout.Bytes(), nil
}

// Firewall installs and removes the selected backend's owned rules.
type Firewall struct {
	Run      Runner
	IPTables string // iptables executable name or path
	Restore  string // iptables-restore executable name or path
}

// NewFirewall resolves iptables commands through PATH and executes them on the host.
func NewFirewall() *Firewall {
	return &Firewall{Run: ExecRunner{}, IPTables: "iptables", Restore: "iptables-restore"}
}

// Apply installs the selected backend's interception rules idempotently.
func (f *Firewall) Apply(ctx context.Context, p Plan) error {
	if p.Backend == model.FirewallBackendNFTables {
		return f.applyNFT(ctx, p)
	}
	rules := p.Render()
	if strings.Contains(rules, " --ctstate DNAT ") {
		// Check the DNAT conntrack match before committing any table. Legacy
		// restore can commit earlier tables before rejecting a later one.
		if err := f.restore(ctx, rules, "--test"); err != nil {
			return fmt.Errorf("firewall rule preflight: %w", err)
		}
	}
	if err := f.restore(ctx, rules); err != nil {
		return err
	}
	for _, j := range p.Jumps() {
		if f.Run.Run(ctx, "", f.IPTables, "-w", "-t", j.Table, "-C", j.From, "-j", j.To) == nil {
			continue
		}
		if err := f.Run.Run(ctx, "", f.IPTables, "-w", "-t", j.Table, "-I", j.From, "1", "-j", j.To); err != nil {
			return describeJumpInsertFailure(ctx, j, err)
		}
	}
	return nil
}

// PreflightIPTables checks that the legacy tools can read the hooks and
// validate the candidate rules without applying them during a backend switch.
func (f *Firewall) PreflightIPTables(ctx context.Context, p Plan) error {
	probed := map[[2]string]bool{}
	for _, j := range p.Jumps() {
		key := [2]string{j.Table, j.From}
		if probed[key] {
			continue
		}
		if err := f.Run.Run(ctx, "", f.IPTables, "-w", "-t", j.Table, "-S", j.From); err != nil {
			return fmt.Errorf("inspect iptables %s/%s: %w", j.Table, j.From, err)
		}
		probed[key] = true
	}
	if p.DNSPort == 0 {
		// The production plan gets the actual port after binding the sockets.
		p.DNSPort = 1
	}
	if err := f.restore(ctx, p.Render(), "--test"); err != nil {
		return fmt.Errorf("validate iptables firewall: %w", err)
	}
	return nil
}

func (f *Firewall) restore(ctx context.Context, rules string, options ...string) error {
	wait := true
	err := f.Run.Run(ctx, rules, f.Restore, append([]string{"-w", "--noflush"}, options...)...)
	if restoreRejectsWait(err) {
		wait = false
		// Legacy restore rejects the option before reading or applying the plan.
		err = f.Run.Run(ctx, rules, f.Restore, append([]string{"--noflush"}, options...)...)
	}
	if err != nil {
		return describeRestoreFailure(err, rules, wait)
	}
	return nil
}

// MissingJumpTarget identifies the legacy diagnostic for an absent owned chain.
const MissingJumpTarget = "missing_target"

// JumpInsertFailure describes the failing insertion, not the preceding probe.
type JumpInsertFailure struct {
	Jump
	ExitCode int
	Reason   string
	Err      error
}

func (f *JumpInsertFailure) Error() string { return f.Err.Error() }
func (f *JumpInsertFailure) Unwrap() error { return f.Err }

func describeJumpInsertFailure(ctx context.Context, j Jump, err error) *JumpInsertFailure {
	code, reason := jumpCommandStatus(ctx, err)
	if reason == "command_failed" {
		var exit *exec.ExitError
		if errors.As(err, &exit) && missingJumpTarget(exit.Stderr, j.To) {
			reason = MissingJumpTarget
		}
	}
	return &JumpInsertFailure{Jump: j, ExitCode: code, Reason: reason, Err: err}
}

func restoreRejectsWait(err error) bool {
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return false
	}
	firstLine, _, _ := bytes.Cut(exit.Stderr, []byte("\n"))
	// Match only the glibc and musl getopt diagnostics for the short -w option.
	return bytes.HasSuffix(firstLine, []byte(": invalid option -- 'w'")) ||
		bytes.HasSuffix(firstLine, []byte(": unrecognized option: w"))
}

// Detach disables interception by removing the owned native table or the exact
// iptables entry jumps, leaving unrelated rules untouched.
func (f *Firewall) Detach(ctx context.Context, p Plan) error {
	if p.Backend == model.FirewallBackendNFTables {
		return f.RemoveNFT(ctx)
	}
	return f.detach(ctx, p, false)
}

// DetachKeepingFakeIPGuard removes stale interception jumps but leaves the
// existing pool fence in service while ordinary FakeIP DNS is suspended.
func (f *Firewall) DetachKeepingFakeIPGuard(ctx context.Context, p Plan) error {
	return errors.Join(f.EnsureFakeIPPoolGuard(ctx), f.detach(ctx, p, true))
}

func (f *Firewall) detach(ctx context.Context, p Plan, keepFakeIPGuard bool) error {
	var errs []error
	jumps := p.Jumps()
	for i := len(jumps) - 1; i >= 0; i-- {
		j := jumps[i]
		if keepFakeIPGuard && j == forwardToQUIC {
			continue
		}
		for {
			if err := ctx.Err(); err != nil {
				return errors.Join(append(errs, err)...)
			}
			err := f.Run.Run(ctx, "", f.IPTables, "-w", "-t", j.Table, "-D", j.From, "-j", j.To)
			if err == nil {
				continue // Remove duplicate jumps as well.
			}
			if !jumpAbsent(err, j) {
				errs = append(errs, err)
			}
			break
		}
	}
	return errors.Join(errs...)
}

func jumpAbsent(err error, j Jump) bool {
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return false
	}
	return bytes.Contains(exit.Stderr, []byte("Bad rule (does a matching rule exist in that chain?)")) ||
		bytes.Contains(exit.Stderr, []byte("No chain/target/match by that name.")) ||
		missingJumpTarget(exit.Stderr, j.To) ||
		bytes.Contains(exit.Stderr, []byte("Chain '"+j.To+"' does not exist")) ||
		bytes.Contains(exit.Stderr, []byte("can't initialize iptables table `"+j.Table+"': Table does not exist"))
}

func missingJumpTarget(stderr []byte, target string) bool {
	return bytes.Contains(stderr, []byte("Couldn't load target `"+target+"':No such file or directory"))
}

// Remove removes owned rules so clients return to the router resolver.
func (f *Firewall) Remove(ctx context.Context, p Plan) error {
	if err := f.Detach(ctx, p); err != nil {
		return err
	}
	if p.Backend == model.FirewallBackendNFTables {
		return nil
	}
	var errs []error
	jumps := p.Jumps()
	seen := map[string]bool{}
	for _, j := range jumps {
		key := j.Table + "/" + j.To
		if seen[key] {
			continue
		}
		seen[key] = true
		if err := f.Run.Run(ctx, "", f.IPTables, "-w", "-t", j.Table, "-F", j.To); err != nil && !jumpAbsent(err, j) {
			errs = append(errs, err)
			continue
		}
		if err := f.Run.Run(ctx, "", f.IPTables, "-w", "-t", j.Table, "-X", j.To); err != nil && !jumpAbsent(err, j) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Healthy checks that all required interception hooks are active.
func (f *Firewall) Healthy(ctx context.Context, p Plan) bool {
	return f.Check(ctx, p) == nil
}

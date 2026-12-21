package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/route/rule"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// watchdogRunner models a disappearing TCP jump at the command boundary.
type watchdogRunner struct {
	missing, sticky bool
	dropAfterInsert bool
	dropNextCheck   bool
	applyCalls      int
	restoreInput    string
	onRestore       func(context.Context)
	applyErr        error
	applyErrAt      int
	applyDelay      time.Duration
	insertErr       error
}

func (r *watchdogRunner) Run(ctx context.Context, input string, name string, args ...string) error {
	if name == "iptables-restore" {
		if slices.Contains(args, "--test") {
			return ctx.Err()
		}
		r.applyCalls++
		r.restoreInput = input
		if r.onRestore != nil {
			r.onRestore(ctx)
		}
		time.Sleep(r.applyDelay)
		if err := ctx.Err(); err != nil {
			return err
		}
		if r.applyErrAt == 0 || r.applyCalls == r.applyErrAt {
			return r.applyErr
		}
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(args) < 4 {
		return fmt.Errorf("unexpected short firewall command: %s %v", name, args)
	}
	if args[3] == "-D" {
		if args[len(args)-1] == netfilter.ChainTCP && !r.missing {
			r.missing = true
			return nil
		}
		return &exec.ExitError{Stderr: []byte("Bad rule (does a matching rule exist in that chain?)")}
	}
	if args[len(args)-1] != netfilter.ChainTCP {
		return nil
	}
	switch args[3] {
	case "-C":
		if r.dropNextCheck {
			r.missing = true
			r.dropNextCheck = false
		}
		if r.missing {
			return errors.New("synthetic check failure")
		}
	case "-I":
		if r.insertErr != nil {
			return r.insertErr
		}
		r.missing = r.sticky
		r.dropNextCheck = r.dropAfterInsert
		r.dropAfterInsert = false
	}
	return nil
}

func TestWatchdogVerifiesAndRecordsRecovery(t *testing.T) {
	for _, tc := range []struct {
		name            string
		missing, sticky bool
		applyErr        error
		wantCount       int
		wantOutcome     string
	}{
		{name: "healthy"},
		{name: "restored", missing: true, wantCount: 1, wantOutcome: "restored"},
		{name: "verification failed", missing: true, sticky: true, wantOutcome: "verify_failed"},
		{name: "apply failed", missing: true, applyErr: errors.New("synthetic apply failure"), wantOutcome: "apply_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, runner := eventDaemon(t, time.Hour)
			runner.missing, runner.sticky, runner.applyErr = tc.missing, tc.sticky, tc.applyErr
			var logs bytes.Buffer
			d.log = slog.New(slog.NewTextHandler(&logs, nil))
			d.watch(context.Background())
			require.Equal(t, tc.wantCount, d.restored, "restorations")
			if tc.sticky {
				require.Equal(t, 2, runner.applyCalls, "persistent verification failure should attempt exactly two repairs")
			}
			if tc.wantOutcome == "apply_failed" || tc.wantOutcome == "verify_failed" {
				require.Contains(t, logs.String(), "rule restoration failed", "missing system error")
				require.Contains(t, logs.String(), "trigger=watchdog", "missing system error")
			} else {
				require.Empty(t, logs.String(), "routine repair duplicated into system log")
			}
			entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
			if tc.wantOutcome == "" {
				require.Empty(t, entries, "healthy firewall produced audit entries")
				return
			}
			require.Len(t, entries, 1, "audit entries")
			raw, err := json.Marshal(entries[0])
			require.NoError(t, err)
			var event struct {
				Firewall *struct {
					Outcome    string
					Trigger    string
					DurationMS *int64 `json:"duration_ms"`
					Before     *struct {
						Table, Chain, Target, Error string
						ExitCode                    int `json:"exit_code"`
					}
					After      *struct{ Target string }
					ApplyError string `json:"apply_error"`
				}
			}
			require.NoError(t, json.Unmarshal(raw, &event))
			require.NotNil(t, event.Firewall, "missing firewall evidence: %s", raw)
			f := event.Firewall
			require.Equal(t, "watchdog", f.Trigger, "recovery source or duration missing: %s", raw)
			require.NotNil(t, f.DurationMS, "recovery source or duration missing: %s", raw)
			require.GreaterOrEqual(t, *f.DurationMS, int64(0), "recovery source or duration missing: %s", raw)
			require.Equal(t, tc.wantOutcome, f.Outcome, "unexpected evidence: %s", raw)
			require.NotNil(t, f.Before, "unexpected evidence: %s", raw)
			b := f.Before
			require.Equal(t, "nat", b.Table, "check failure context lost: %s", raw)
			require.Equal(t, "PREROUTING", b.Chain, "check failure context lost: %s", raw)
			require.Equal(t, "KEENPROXY_TCP", b.Target, "check failure context lost: %s", raw)
			require.Equal(t, -1, b.ExitCode, "check failure context lost: %s", raw)
			require.Contains(t, b.Error, "synthetic check failure", "check failure context lost: %s", raw)
			require.Equal(t, tc.sticky, f.After != nil, "incorrect recovery evidence: %s", raw)
			require.Equal(t, tc.applyErr != nil, f.ApplyError != "", "incorrect recovery evidence: %s", raw)
			require.Contains(t, entries[0].Details, "KEENPROXY_TCP", "missing readable details: %+v", entries[0])
			require.Contains(t, entries[0].Details, "synthetic check failure", "missing readable details: %+v", entries[0])
			if tc.applyErr != nil {
				require.Contains(t, entries[0].Details, tc.applyErr.Error(), "Apply failure missing from readable audit details: %+v", entries[0])
			}
			if tc.wantCount == 1 {
				require.Equal(t, "Interception rules restored", entries[0].Action, "unexpected success action: %+v", entries[0])
			}
			if tc.wantCount == 0 {
				require.Equal(t, "Interception rules not restored", entries[0].Action, "unexpected failure action: %+v", entries[0])
			}
		})
	}
}

type interruptedFirewallRunner struct {
	cancel                    context.CancelFunc
	cancelAt, calls, restores int
}

func (r *interruptedFirewallRunner) Run(ctx context.Context, _ string, name string, _ ...string) error {
	r.calls++
	if name == "iptables-restore" {
		r.restores++
	}
	if r.calls == r.cancelAt {
		r.cancel()
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if r.calls == 1 {
		return errors.New("synthetic missing jump")
	}
	return nil
}

func TestFirewallRecoveryIgnoresShutdown(t *testing.T) {
	for _, trigger := range []string{"watchdog", "netfilter_hook"} {
		for _, phase := range []string{"before check", "during check", "during apply", "during verification"} {
			t.Run(trigger+"/"+phase, func(t *testing.T) {
				d, _ := eventDaemon(t, time.Hour)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				runner := &interruptedFirewallRunner{cancel: cancel}
				wantRestores := 0
				switch phase {
				case "before check":
					cancel()
				case "during check":
					runner.cancelAt = 1
				case "during apply":
					runner.cancelAt, wantRestores = 2, 1
				case "during verification":
					runner.cancelAt, wantRestores = 3+len(d.plan.Jumps()), 1
				}
				d.opt.Firewall.Run = runner
				var logs bytes.Buffer
				d.log = slog.New(slog.NewTextHandler(&logs, nil))
				if trigger == "watchdog" {
					d.watch(ctx)
				} else {
					d.checkFirewallEvent(ctx, trigger)
				}
				entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
				require.Equal(t, 0, d.restored, "shutdown recorded recovery")
				require.Empty(t, entries, "shutdown recorded recovery")
				require.Empty(t, logs.String(), "shutdown recorded recovery")
				require.Equal(t, wantRestores, runner.restores, "commands after shutdown: calls=%d", runner.calls)
				if phase == "before check" {
					require.Equal(t, 0, runner.calls, "commands after shutdown")
				}
			})
		}
	}
}

func TestWatchdogLeavesStoppedInterceptionAlone(t *testing.T) {
	for _, changedNeighbors := range []bool{false, true} {
		t.Run(fmt.Sprint(changedNeighbors), func(t *testing.T) {
			d, runner := eventDaemon(t, time.Hour)
			d.opt.RuleSetDir = t.TempDir()
			d.planOn = false
			if changedNeighbors {
				d.neighbors = devices.Neighbors{Unique: map[string]devices.ARPBinding{"00:11:22:33:44:55": {IP: netip.MustParseAddr("192.0.2.10")}}}
			}
			d.watch(context.Background())
			require.Equal(t, 0, d.restored, "watchdog modified intentionally stopped interception")
			require.True(t, runner.missing, "watchdog modified intentionally stopped interception")
			require.Empty(t, d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries, "watchdog modified intentionally stopped interception")
		})
	}
}

func TestWatchdogRecoversAfterFailedApplyAndRollback(t *testing.T) {
	for _, trigger := range []string{"watchdog", "netfilter_hook"} {
		t.Run(trigger, func(t *testing.T) {
			ctx := context.Background()
			d, runner := eventDaemon(t, time.Hour)
			d.opt.RuleSetDir = t.TempDir()
			d.opt.ConfigPath = filepath.Join(t.TempDir(), "config.yaml")
			cfg := &model.Config{}
			cfg.Defaults()
			cfg.DNS.Listen = "127.0.0.1:0"
			cfg.DNS.FirefoxCanary = true
			cfg.DNS.BypassSources = []string{"192.0.2.53"}
			if trigger == "netfilter_hook" {
				cfg.Groups = []model.Group{{Name: "Country route", Target: model.TargetDirect, Countries: []string{"RU"}}}
			}
			cfg.Intercept.TCPPort = freeRedirectTCPPort(t)

			d.planOn = false
			require.NoError(t, d.Apply(ctx, cfg), "initial apply")
			stopped := false
			t.Cleanup(func() {
				if !stopped {
					d.shutdown()
				}
			})

			listening := d.dns
			assertDNS := func(code int) {
				t.Helper()
				for _, network := range []string{"udp", "tcp"} {
					client := &dns.Client{Net: network, Timeout: time.Second}
					r, _, err := client.Exchange(new(dns.Msg).SetQuestion("use-application-dns.net.", dns.TypeA), listening.Addr())
					if assert.NoError(t, err, "%s DNS: wanted %s", network, dns.RcodeToString[code]) {
						assert.Equal(t, code, r.Rcode, "%s DNS: wanted %s, got %v", network, dns.RcodeToString[code], r)
						assert.Empty(t, r.Answer, "%s DNS: wanted %s, got %v", network, dns.RcodeToString[code], r)
					}
				}
			}
			next := d.Config()
			// Match the panel's normalization of omitted groups or entries.
			if len(next.Groups) == 0 {
				next.Groups = []model.Group{}
			} else {
				next.Groups[0].Entries = []string{}
			}
			next.LAN.Interface = "lan-test"
			next.DNS.BypassSources = []string{"192.0.2.54"}
			runner.applyErr = &exec.ExitError{Stderr: []byte("iptables-restore: line 4 failed\n")}
			err := d.Apply(ctx, next)
			require.ErrorIs(t, err, runner.applyErr, "failed apply")
			var rollbackErr *ApplyRollbackError
			assert.ErrorAs(t, err, &rollbackErr, "Apply did not report the failed rollback")
			entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
			latest := entries[0]
			diag := latest.FirewallApply
			require.NotNil(t, diag, "apply and rollback diagnostics were not retained: %+v", latest)
			require.NotNil(t, diag.Restore, "apply and rollback diagnostics were not retained: %+v", latest)
			require.NotNil(t, diag.RollbackRestore, "apply and rollback diagnostics were not retained: %+v", latest)
			require.Equal(t, 4, diag.Restore.Line, "apply and rollback diagnostics were not retained: %+v", latest)
			require.Equal(t, "nat", diag.Restore.Table, "apply and rollback diagnostics were not retained: %+v", latest)
			require.Equal(t, netfilter.ChainDNS, diag.Restore.Chain, "apply and rollback diagnostics were not retained: %+v", latest)
			require.Equal(t, 4, diag.RollbackRestore.Line, "apply and rollback diagnostics were not retained: %+v", latest)
			require.Equal(t, 3, runner.applyCalls, "expected failed rollback to leave the previous plan pending")
			require.False(t, d.planOn, "expected failed rollback to leave the previous plan pending")
			require.Equal(t, cfg.LAN.Interface, d.Config().LAN.Interface, "expected failed rollback to leave the previous plan pending")
			require.Same(t, listening, d.dns, "changing DNS interception exceptions restarted the DNS listener")
			assertDNS(dns.RcodeServerFailure)
			runner.applyErr = nil
			if trigger == "watchdog" {
				// Neighbor discovery must continue even while the previous plan is pending.
				d.neighbors = devices.Neighbors{Unique: map[string]devices.ARPBinding{"00:11:22:33:44:55": {IP: netip.MustParseAddr("192.0.2.10")}}}
				d.watch(ctx)
				require.Empty(t, d.neighbors.Unique, "watchdog left stale neighbors")
			} else {
				// Residual jumps do not prove the pending rules were installed.
				runner.missing = false
				d.checkFirewallEvent(ctx, trigger)
			}
			require.True(t, d.Status(ctx).Firewall, "previous plan did not recover")
			require.Equal(t, 1, d.restored, "previous plan did not recover")
			require.Equal(t, 4, runner.applyCalls, "previous plan did not recover")
			require.Contains(t, runner.restoreInput, "-s 192.0.2.53/32", "recovered firewall did not use previous DNS bypass sources")
			require.NotContains(t, runner.restoreInput, "-s 192.0.2.54/32", "recovered firewall did not use previous DNS bypass sources")
			assertDNS(dns.RcodeNameError)
			d.shutdown()
			stopped = true
			require.True(t, runner.missing, "shutdown left the recovered interception rules installed")
		})
	}
}

func TestApplyAuditsRestoreFailureWithSuccessfulRollback(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	runner := &watchdogRunner{missing: true}
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), runner)
	t.Cleanup(d.shutdown)
	cfg := quietConfig(t)
	cfg.DNS.BypassSources = []string{"192.0.2.53"}
	require.NoError(t, d.Apply(ctx, cfg), "initial apply")

	next := d.Config()
	next.DNS.BypassSources = []string{"192.0.2.54"}
	runner.applyErr = &exec.ExitError{Stderr: []byte("iptables-restore: line 4 failed\n")}
	runner.applyErrAt = runner.applyCalls + 1
	err := d.Apply(ctx, next)
	var rollbackErr *ApplyRollbackError
	require.ErrorIs(t, err, runner.applyErr, "Apply should report only the draft restore failure")
	require.False(t, errors.As(err, &rollbackErr), "Apply should report only the draft restore failure, got %v", err)
	require.Equal(t, runner.applyErrAt+1, runner.applyCalls, "previous firewall not restored")
	require.True(t, d.Status(ctx).Firewall, "previous firewall not restored")
	require.Contains(t, runner.restoreInput, "-s 192.0.2.53/32", "previous firewall not restored")
	require.NotContains(t, runner.restoreInput, "-s 192.0.2.54/32", "previous firewall not restored")
	entries := d.Journal(journal.Audit).Find(journal.Query{Text: "Configuration apply failed"}, nil).Entries
	require.Len(t, entries, 1, "expected one failed apply audit entry, got %+v", entries)
	diag := entries[0].FirewallApply
	require.NotNil(t, diag, "audit should retain only the draft restore failure on line 4")
	require.NotNil(t, diag.Restore, "audit should retain only the draft restore failure on line 4: %+v", diag)
	require.Equal(t, 4, diag.Restore.Line, "audit should retain only the draft restore failure on line 4: %+v", diag)
	require.Nil(t, diag.RollbackRestore, "audit should retain only the draft restore failure on line 4: %+v", diag)
}

func TestApplyFailedRollbackDetachesOnlyLiveRules(t *testing.T) {
	for _, tc := range []struct {
		name              string
		draftRestoreFails bool
	}{
		{name: "draft DNS bind failed before touching the firewall"},
		{name: "draft restore failure already cleaned up the firewall", draftRestoreFails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			holdMemoryLimit(t)
			ctx := t.Context()
			cfg := quietConfig(t)
			runner := &topologyDetachRunner{watchdogRunner: &watchdogRunner{missing: true}}
			d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
			t.Cleanup(d.shutdown)
			require.NoError(t, d.Apply(ctx, cfg))
			draft := d.Config()
			var draftFailure error
			if tc.draftRestoreFails {
				draft.DNS.BypassSources = []string{"192.0.2.53"}
				draftFailure = errors.New("draft restore failed")
				runner.applyErr, runner.applyErrAt = draftFailure, runner.applyCalls+1
			} else {
				draft.DNS.Listen = occupyApplyDNSPort(t)
				draftFailure = syscall.EADDRINUSE
			}
			readTopology := d.readTopology
			d.readTopology = func(read *model.Config) (topology.Topology, error) {
				if read.DNS.Listen == cfg.DNS.Listen && len(read.DNS.BypassSources) == 0 {
					// After confirmed cleanup, subsequent firewall commands could
					// fail independently while the rollback topology is unavailable.
					runner.denyDetach = tc.draftRestoreFails
					return topology.Topology{}, errors.New("rollback route dump interrupted")
				}
				return readTopology(read)
			}
			err := d.Apply(ctx, draft)
			runner.denyDetach = false
			var rollback *ApplyRollbackError
			require.ErrorIs(t, err, draftFailure, "want the draft failure with a failed rollback")
			require.ErrorAs(t, err, &rollback, "want the draft failure with a failed rollback")
			require.True(t, runner.missing, "expected the TCP jump to be absent without a spurious detach failure")
			require.False(t, rollback.detachFailed, "expected the TCP jump to be absent without a spurious detach failure")
			got := d.Config()
			require.Equal(t, cfg.DNS.Listen, got.DNS.Listen, "failed rollback retained draft DNS configuration: %+v", got.DNS)
			require.Empty(t, got.DNS.BypassSources, "failed rollback retained draft DNS configuration: %+v", got.DNS)
		})
	}
}

// occupyApplyDNSPort reserves UDP after probing TCP to avoid the active redirect range.
func occupyApplyDNSPort(t *testing.T) string {
	t.Helper()
	udp, tcp := listenDNSPair(t)
	t.Cleanup(func() { _ = udp.Close() })
	require.NoError(t, tcp.Close())
	return udp.LocalAddr().String()
}

func TestApplyAuditsRollbackRestoreAfterDraftDNSFailure(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	cfg := quietConfig(t)
	runner := &watchdogRunner{missing: true}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	require.NoError(t, d.Apply(ctx, cfg))

	draft := d.Config()
	draft.DNS.Listen = occupyApplyDNSPort(t)
	runner.applyErrAt = runner.applyCalls + 1
	runner.applyErr = &exec.ExitError{Stderr: []byte("iptables-restore: line 4 failed\n")}
	var rollback *ApplyRollbackError
	err := d.Apply(ctx, draft)
	require.ErrorIs(t, err, syscall.EADDRINUSE, "want the draft DNS bind failure with a failed rollback")
	require.ErrorAs(t, err, &rollback, "want the draft DNS bind failure with a failed rollback")
	entries := d.Journal(journal.Audit).Find(journal.Query{Text: "Configuration apply failed"}, nil).Entries
	require.Len(t, entries, 1, "expected one failed apply audit entry, got %+v", entries)
	diag := entries[0].FirewallApply
	require.NotNil(t, diag, "audit lost rollback-only restore failure")
	require.Nil(t, diag.Restore, "audit lost rollback-only restore failure: %+v", diag)
	require.NotNil(t, diag.RollbackRestore, "audit lost rollback-only restore failure: %+v", diag)
	require.Equal(t, 4, diag.RollbackRestore.Line, "audit lost rollback-only restore failure: %+v", diag)
	require.Equal(t, "nat", diag.RollbackRestore.Table, "audit lost rollback-only restore failure: %+v", diag)
	require.Equal(t, netfilter.ChainDNS, diag.RollbackRestore.Chain, "audit lost rollback-only restore failure: %+v", diag)
}

func TestCanceledApplyRestoresPreviousFirewall(t *testing.T) {
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	path := writeSavedConfig(t, cfg)
	saved, err := os.ReadFile(path)
	require.NoError(t, err)
	runner := &watchdogRunner{missing: true}
	d := newMemoryDaemon(t, path, runner)
	d.runCtx = t.Context()
	t.Cleanup(d.shutdown)
	d.mu.Lock()
	blocked, err := d.startLocked(d.runCtx, d.applyLocked)
	d.mu.Unlock()
	require.NoError(t, err, "startup")
	require.Nil(t, blocked, "startup")
	oldPlan := runner.restoreInput

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	runner.onRestore = func(ctx context.Context) {
		switch runner.applyCalls {
		case 2:
			assert.NotEqual(t, oldPlan, runner.restoreInput, "draft did not change the firewall plan")
			cancel()
		case 3:
			_, ok := ctx.Deadline()
			assert.True(t, ok, "firewall rollback has no deadline")
		}
	}
	next := d.Config()
	next.LAN.Interface = "lan-test"
	require.ErrorIs(t, d.Apply(ctx, next), context.Canceled, "canceled apply")
	require.Equal(t, 3, runner.applyCalls, "previous firewall not restored before Apply returned")
	require.Equal(t, oldPlan, runner.restoreInput, "previous firewall not restored before Apply returned")
	require.False(t, d.planPending, "previous firewall not restored before Apply returned")
	require.True(t, d.Status(d.runCtx).Firewall, "previous firewall not restored before Apply returned")
	require.Equal(t, cfg.LAN.Interface, d.Config().LAN.Interface, "active LAN")
	gotSaved, err := os.ReadFile(path)
	require.NoError(t, err, "canceled apply changed saved configuration")
	require.Equal(t, saved, gotSaved, "canceled apply changed saved configuration")
}

func TestApplyRefreshesNeighborsOnIngressChange(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	const (
		mac     = "02:00:00:00:00:01"
		oldIP   = "192.0.2.10"
		staleIP = "192.0.2.11"
		newIP   = "198.51.100.20"
		movedIP = "198.51.100.21"
		oldLAN  = "lan-old"
		newLAN  = "lan-new"
	)
	cfg := quietConfig(t)
	cfg.DNS.Listen = "0.0.0.0:0"
	cfg.LAN.AdditionalInterfaces = []string{oldLAN}
	cfg.Clients = []model.Client{{MAC: mac, Mode: model.ModeSplit}}
	runner := &watchdogRunner{missing: true}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	writeARP := func(old, next string) {
		t.Helper()
		arp := fmt.Sprintf("IP address HW type Flags HW address Mask Device\n%s 0x1 0x2 %s * %s\n%s 0x1 0x2 %s * %s\n",
			old, mac, oldLAN, next, mac, newLAN)
		require.NoError(t, os.WriteFile(d.opt.ARPPath, []byte(arp), 0o600))
	}
	check := func(phase, want string) {
		t.Helper()
		binding := d.neighbors.Unique[mac]
		require.Equal(t, want, binding.IP.String(), "%s: neighbors = %+v, want %s at %s", phase, d.neighbors, mac, want)
		require.Len(t, d.neighbors.Unique, 1, "%s: neighbors = %+v, want %s at %s", phase, d.neighbors, mac, want)
		rules, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, "clients-split.json"))
		require.NoError(t, err)
		for _, ip := range []string{oldIP, staleIP, newIP, movedIP} {
			inRules := bytes.Contains(rules, []byte(ip+"/32"))
			inFirewall := strings.Contains(runner.restoreInput, "-s "+ip+"/32")
			require.Equal(t, ip == want, inRules, "%s: ip %s: in rules=%t, in firewall=%t, want %t", phase, ip, inRules, inFirewall, ip == want)
			require.Equal(t, ip == want, inFirewall, "%s: ip %s: in rules=%t, in firewall=%t, want %t", phase, ip, inRules, inFirewall, ip == want)
			for _, iface := range []string{cfg.LAN.Interface, oldLAN, newLAN} {
				match := " -i " + iface + " -s " + ip + "/32 "
				require.Equal(t, ip == want && iface == binding.Interface, strings.Contains(runner.restoreInput, match), "%s: unexpected scope for %s on %s:\n%s", phase, ip, iface, runner.restoreInput)
			}
		}
	}
	writeARP(oldIP, newIP)
	d.mu.Lock()
	blocked, err := d.startLocked(ctx, d.applyLocked)
	d.mu.Unlock()
	require.NoError(t, err, "startup")
	require.Nil(t, blocked, "startup")
	check("startup", oldIP)

	writeARP(staleIP, newIP) // A rollback rescan would pick staleIP instead of the prior snapshot.
	next := d.Config()
	next.LAN.AdditionalInterfaces = []string{newLAN}
	runner.applyErr = errors.New("reject draft firewall plan")
	runner.applyErrAt = 2
	runner.onRestore = func(context.Context) {
		if runner.applyCalls == 2 {
			check("draft before failure", newIP)
		}
	}
	require.ErrorIs(t, d.Apply(ctx, next), runner.applyErr, "failed apply")
	lan := d.Config().LAN
	require.Equal(t, 3, runner.applyCalls, "old ingress was not rolled back: LAN=%+v", lan)
	require.Equal(t, []string{oldLAN}, []string(lan.AdditionalInterfaces), "old ingress was not rolled back: LAN=%+v", lan)
	check("rollback", oldIP)

	// Reject another draft after its dependencies were installed, then block
	// restoring the previous client rule-set before its plan can be installed.
	next.DNS.FirefoxCanary = !cfg.DNS.FirefoxCanary
	blockedWrite := filepath.Join(d.opt.RuleSetDir, "clients-split.json")
	runner.applyErrAt = 4
	runner.onRestore = func(context.Context) {
		if runner.applyCalls == 4 {
			check("draft before incomplete rollback", newIP)
			blockRuleSetDestination(t, blockedWrite)
		}
	}
	require.ErrorIs(t, d.Apply(ctx, next), runner.applyErr, "apply with incomplete rollback")
	require.False(t, d.planOn, "incomplete rollback did not retain the previous config and snapshot with interception disabled")
	require.False(t, d.planPending, "incomplete rollback did not retain the previous config and snapshot with interception disabled")
	require.NotNil(t, d.apply.rollbackPending, "incomplete rollback did not retain the previous config and snapshot with interception disabled")
	require.Empty(t, d.Status(ctx).DNS, "incomplete rollback did not retain the previous config and snapshot with interception disabled")
	require.Equal(t, cfg.DNS.FirefoxCanary, d.Config().DNS.FirefoxCanary, "incomplete rollback did not retain the previous config and snapshot with interception disabled")
	require.Equal(t, oldIP, d.neighbors.Unique[mac].IP.String(), "incomplete rollback did not retain the previous config and snapshot with interception disabled")
	d.checkFirewallEvent(ctx, "netfilter_hook")
	d.watch(ctx)
	require.Equal(t, 4, runner.applyCalls, "attempted to install a plan before restoring dependencies")
	require.False(t, d.planOn, "attempted to install a plan before restoring dependencies")
	require.NoError(t, os.Remove(blockedWrite))
	d.watch(ctx)
	require.Equal(t, 5, runner.applyCalls, "watchdog did not restore the previous plan and DNS")
	require.True(t, d.planOn, "watchdog did not restore the previous plan and DNS")
	require.Nil(t, d.apply.rollbackPending, "watchdog did not restore the previous plan and DNS")
	require.NotEmpty(t, d.Status(ctx).DNS, "watchdog did not restore the previous plan and DNS")
	check("watchdog rollback", oldIP)

	require.NoError(t, d.Apply(ctx, next), "apply changed ingress")
	check("successful apply", newIP)
	require.Contains(t, lastAudit(t, d, "Apply configuration"), "LAN interfaces changed", "ingress change missing from audit")

	writeARP(staleIP, movedIP)
	unrelated := d.Config()
	unrelated.DNS.BypassSources = []string{"203.0.113.53"}
	require.NoError(t, d.Apply(ctx, unrelated), "apply unrelated change")
	check("unrelated apply", newIP)
	d.watch(ctx)
	check("watchdog", movedIP)
}

func TestApplyMACOnlyOffClientNeighbors(t *testing.T) {
	holdMemoryLimit(t)
	const (
		mac    = "02:00:00:00:00:01"
		ip     = "192.0.2.10"
		subnet = "192.0.2.0/24"
		lan    = "lan0"
		header = "IP address HW type Flags HW address Mask Device\n"
		label  = "Test device"
	)
	known := header + fmt.Sprintf("%s 0x1 0x2 %s * %s\n", ip, mac, lan)
	addr := netip.MustParseAddr(ip)
	bypass := "-A " + netfilter.ChainTCP + " -s " + ip + "/32 -j RETURN\n"
	for _, tc := range []struct {
		name                  string
		beforeARP, afterARP   string // Empty input means the ARP file is unavailable.
		beforeMode            model.Mode
		changeIngress, reject bool
		wantExcluded          bool
		wantName              string
	}{
		{name: "learned after startup", beforeARP: header, afterARP: known, wantExcluded: true, wantName: label},
		{name: "ARP unavailable with stale binding", beforeARP: known, beforeMode: model.ModeSplit, reject: true},
		{name: "ARP unavailable without binding", beforeARP: header, reject: true},
		{name: "ARP unavailable with ingress change", beforeARP: known, beforeMode: model.ModeSplit, changeIngress: true, reject: true},
		{name: "partial ARP with oversized row", beforeARP: known, beforeMode: model.ModeSplit, afterARP: known + strings.Repeat("x", 128<<10) + "\n", reject: true},
		{name: "ARP now empty", beforeARP: known, afterARP: header, beforeMode: model.ModeSplit},
		{name: "unrelated DNS Apply", beforeARP: known, beforeMode: model.ModeOff, wantExcluded: true, wantName: label},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := WithActor(t.Context(), Actor{Who: "user"})
			cfg := quietConfig(t)
			cfg.LAN = model.LAN{Interface: lan, WAN: "wan0"}
			cfg.Networks = []model.Network{{CIDR: subnet, Mode: model.ModeSplit}}
			if tc.beforeMode != model.ModeInherit {
				cfg.Clients = []model.Client{{MAC: mac, Name: label, Mode: tc.beforeMode}}
			}
			runner := &watchdogRunner{missing: true}
			d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
			t.Cleanup(d.shutdown)
			writeARP := func(contents string) {
				t.Helper()
				var err error
				if contents == "" {
					err = os.Remove(d.opt.ARPPath)
				} else {
					err = os.WriteFile(d.opt.ARPPath, []byte(contents), 0o600)
				}
				require.NoError(t, err)
			}
			writeARP(tc.beforeARP)
			d.mu.Lock()
			blocked, err := d.startLocked(ctx, d.applyLocked)
			d.mu.Unlock()
			require.NoError(t, err, "startup")
			require.Nil(t, blocked, "startup")
			checkRules := func(phase, ingress string, excluded bool) {
				t.Helper()
				if excluded {
					assert.Equal(t, []netip.Addr{addr}, d.plan.Excluded, "%s exclusions", phase)
				} else {
					assert.Empty(t, d.plan.Excluded, "%s exclusions", phase)
				}
				redirect := "-A " + netfilter.ChainTCP + " -i " + ingress + " -s " + subnet + " -p tcp -j REDIRECT"
				i, j := strings.Index(runner.restoreInput, bypass), strings.Index(runner.restoreInput, redirect)
				assert.GreaterOrEqual(t, j, 0, "%s: wrong client exception or subnet redirect (want exception=%t):\n%s", phase, excluded, runner.restoreInput)
				if excluded {
					assert.GreaterOrEqual(t, i, 0, "%s: wrong client exception or subnet redirect (want exception=%t):\n%s", phase, excluded, runner.restoreInput)
				} else {
					assert.Equal(t, -1, i, "%s: wrong client exception or subnet redirect (want exception=%t):\n%s", phase, excluded, runner.restoreInput)
				}
				assert.LessOrEqual(t, i, j, "%s: wrong client exception or subnet redirect (want exception=%t):\n%s", phase, excluded, runner.restoreInput)
			}
			checkRules("startup", lan, tc.beforeMode == model.ModeOff)
			if tc.beforeARP == known {
				require.Equal(t, label, d.clientName(addr), "startup did not publish the observed client name")
			}

			writeARP(tc.afterARP)
			before := d.Config()
			next := d.Config()
			if tc.changeIngress {
				next.LAN.Interface = "lan1"
			}
			if tc.beforeMode == model.ModeOff {
				next.DNS.FirefoxCanary = !next.DNS.FirefoxCanary
			} else {
				next.Clients = []model.Client{{MAC: mac, Name: label, Mode: model.ModeOff}}
			}
			if tc.reject {
				readSaved := func() []byte {
					t.Helper()
					raw, err := os.ReadFile(d.opt.ConfigPath)
					require.NoError(t, err)
					return raw
				}
				saved, restores := readSaved(), runner.applyCalls
				var localLog bytes.Buffer
				d.log = slog.New(slog.NewTextHandler(&localLog, nil))
				err := d.Apply(ctx, next)
				got := d.Config()
				assert.Equal(t, before.Revision, got.Revision, "rejected Apply changed the active or saved configuration or installed firewall rules")
				assert.Equal(t, lan, got.LAN.Interface, "rejected Apply changed the active or saved configuration or installed firewall rules")
				if len(before.Clients) == 0 {
					assert.Empty(t, got.Clients, "rejected Apply changed the active or saved configuration or installed firewall rules")
				} else {
					assert.Equal(t, before.Clients, got.Clients, "rejected Apply changed the active or saved configuration or installed firewall rules")
				}
				assert.Equal(t, restores, runner.applyCalls, "rejected Apply changed the active or saved configuration or installed firewall rules")
				assert.Equal(t, saved, readSaved(), "rejected Apply changed the active or saved configuration or installed firewall rules")
				checkRules("rejected Apply", lan, false)
				require.Error(t, err, "want actionable ARP rejection without path")
				require.Contains(t, err.Error(), "ARP", "want actionable ARP rejection without path")
				require.Contains(t, err.Error(), "retry", "want actionable ARP rejection without path")
				require.NotContains(t, err.Error(), d.opt.ARPPath, "want actionable ARP rejection without path")
				assert.Equal(t, err.Error(), lastAudit(t, d, "Configuration rejected"), "ARP rejection audit")
				logStr := localLog.String()
				assert.Contains(t, logStr, "err=", "expected a local ARP failure cause without path")
				assert.NotContains(t, logStr, d.opt.ARPPath, "expected a local ARP failure cause without path")
				assert.Empty(t, d.clientName(addr), "journal retained unverified ownership")
				writeARP(strings.ReplaceAll(known, "* "+lan+"\n", "* "+next.LAN.Interface+"\n"))
				require.NoError(t, d.Apply(ctx, next), "Apply retry with fresh ARP")
				got = d.Config()
				assert.NotEqual(t, before.Revision, got.Revision, "successful retry did not publish and persist the draft")
				assert.NotEqual(t, saved, readSaved(), "successful retry did not publish and persist the draft")
				checkRules("retry", next.LAN.Interface, true)
				return
			}
			require.NoError(t, d.Apply(ctx, next))
			checkRules("immediate Apply", lan, tc.wantExcluded)
			assert.Equal(t, tc.wantName, d.clientName(addr), "client journal name")
		})
	}
}

func TestApplyAndWatchdogPreserveAmbiguousOff(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	const (
		mac     = "02:00:00:00:00:01"
		peerMAC = "02:00:00:00:00:02"
		homeIP  = "192.0.2.10"
		staleIP = "192.0.2.11"
		guestIP = "198.51.100.20"
		movedIP = "198.51.100.21"
	)
	cfg := quietConfig(t)
	cfg.DNS.Listen = "0.0.0.0:0"
	cfg.LAN = model.LAN{Interface: "lan0", WAN: "wan0"}
	cfg.Networks = []model.Network{
		{CIDR: "192.0.2.0/24", Mode: model.ModeSplit},
		{CIDR: "198.51.100.0/24", Mode: model.ModeSplit},
	}
	cfg.Clients = []model.Client{
		{MAC: mac, Mode: model.ModeOff},
		{MAC: peerMAC, IP: homeIP, Mode: model.ModeSplit},
	}
	runner := &watchdogRunner{missing: true}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	row := func(ip, device string) string {
		return fmt.Sprintf("%s 0x1 0x2 %s * %s\n", ip, mac, device)
	}
	peer := fmt.Sprintf("%s 0x1 0x2 %s * lan1\n", homeIP, peerMAC)
	writeARP := func(rows ...string) {
		t.Helper()
		const header = "IP address HW type Flags HW address Mask Device\n"
		require.NoError(t, os.WriteFile(d.opt.ARPPath, []byte(header+strings.Join(rows, "")+peer), 0o600))
	}
	source := func(ip, device string) netfilter.IngressSource {
		return netfilter.IngressSource{IP: netip.MustParseAddr(ip), Interface: device}
	}
	check := func(phase, global string, scoped ...netfilter.IngressSource) {
		t.Helper()
		if global != "" {
			require.Contains(t, runner.restoreInput, "-A "+netfilter.ChainTCP+" -s "+global+"/32 -j RETURN", "%s: expected global bypass for %s", phase, global)
			require.Equal(t, []netip.Addr{netip.MustParseAddr(global)}, d.plan.Excluded, "%s: exclusions", phase)
		} else {
			require.Empty(t, d.plan.Excluded, "%s: exclusions", phase)
		}
		if len(scoped) == 0 {
			require.Empty(t, d.plan.ExcludedIngress, "%s: scoped exclusions", phase)
		} else {
			require.Equal(t, scoped, d.plan.ExcludedIngress, "%s: scoped exclusions", phase)
		}
		for _, e := range scoped {
			rule := "-A " + netfilter.ChainTCP + " -i " + e.Interface + " -s " + e.IP.String() + "/32 -j RETURN"
			require.Contains(t, runner.restoreInput, rule, "%s: expected scoped bypass for %v", phase, e)
		}
	}
	home, guest := row(homeIP, "lan0"), row(guestIP, "lan1")
	wan := row("192.0.2.200", "wan0") // Same MAC inside a participating source subnet, but not on an ingress interface.
	writeARP(home, guest, wan)
	d.mu.Lock()
	blocked, err := d.startLocked(ctx, d.applyLocked)
	d.mu.Unlock()
	require.NoError(t, err, "startup")
	require.Nil(t, blocked, "startup")
	check("startup", homeIP)

	next := d.Config()
	next.LAN.AdditionalInterfaces = []string{"lan1"}
	require.NoError(t, d.Apply(ctx, next))
	check("apply", "", source(homeIP, "lan0"), source(guestIP, "lan1"))
	devicesByMAC := map[string]Device{}
	for _, device := range d.Devices() {
		devicesByMAC[device.MAC] = device
	}
	ambiguous, ok := devicesByMAC[mac]
	require.True(t, ok, "ambiguous MAC not reported without a chosen address: %+v", devicesByMAC)
	require.True(t, ambiguous.BindingUnresolved, "ambiguous MAC not reported without a chosen address: %+v", devicesByMAC)
	require.Empty(t, ambiguous.IP, "ambiguous MAC not reported without a chosen address: %+v", devicesByMAC)
	_, ok = devicesByMAC[peerMAC]
	require.True(t, ok, "resolved peer missing: %+v", devicesByMAC)
	applies := runner.applyCalls
	writeARP(wan, guest, home)
	d.watch(ctx)
	require.Equal(t, applies, runner.applyCalls, "reordered ARP rows reinstalled unchanged rules")
	writeARP(wan, row(guestIP, "lan0"), home)
	d.watch(ctx)
	check("watchdog interface change", "", source(homeIP, "lan0"), source(guestIP, "lan0"))
	guest = row(movedIP, "lan1")
	writeARP(wan, guest, home)
	d.watch(ctx)
	check("watchdog address change", "", source(homeIP, "lan0"), source(movedIP, "lan1"))

	// Fail a draft, then interrupt rollback before it can install the old
	// plan. The watchdog must restore the saved ambiguous snapshot, not
	// use the changed primary address in the ARP file.
	writeARP(row(staleIP, "lan0"), guest, wan)
	next = d.Config()
	next.LAN.AdditionalInterfaces = nil
	blockedWrite := filepath.Join(d.opt.RuleSetDir, "clients-off.json")
	runner.applyErr = errors.New("reject draft firewall plan")
	runner.applyErrAt = runner.applyCalls + 1
	runner.onRestore = func(context.Context) {
		if runner.applyCalls == runner.applyErrAt {
			check("draft before failure", staleIP)
			blockRuleSetDestination(t, blockedWrite)
		}
	}
	require.ErrorIs(t, d.Apply(ctx, next), runner.applyErr, "failed apply")
	require.NotNil(t, d.apply.rollbackPending, "failed rollback did not leave interception disabled pending repair")
	require.False(t, d.planOn, "failed rollback did not leave interception disabled pending repair")
	require.NoError(t, os.Remove(blockedWrite))
	d.watch(ctx)
	require.Nil(t, d.apply.rollbackPending, "watchdog did not complete rollback")
	require.True(t, d.planOn, "watchdog did not complete rollback")
	check("watchdog rollback", "", source(homeIP, "lan0"), source(movedIP, "lan1"))

	// When the second binding expires, the remaining address still belongs
	// to different clients on lan0 and lan1. The exception must stay scoped.
	writeARP(home, wan)
	d.watch(ctx)
	check("watchdog resolved MAC", "", source(homeIP, "lan0"))
	guestRule := "-A " + netfilter.ChainTCP + " -i lan1 -s " + homeIP + "/32"
	require.Contains(t, runner.restoreInput, guestRule+" -p tcp -j REDIRECT", "resolving the MAC disabled interception for another ingress")
	require.NotContains(t, runner.restoreInput, guestRule+" -j RETURN", "resolving the MAC disabled interception for another ingress")
	offRules, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, "clients-off.json"))
	require.NoError(t, err)
	require.NotContains(t, string(offRules), homeIP+"/32", "resolving the MAC put another client in the global Off class")
}

func TestFirewallUsesBoundDNSPort(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	cfg := quietConfig(t) // Explicitly requests an ephemeral DNS port.
	const mac = "02:00:00:00:00:01"
	cfg.Clients = []model.Client{{MAC: mac, Mode: model.ModeSplit}}
	runner := &watchdogRunner{missing: true}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	d.mu.Lock()
	blocked, err := d.startLocked(ctx, d.applyLocked)
	d.mu.Unlock()
	require.NoError(t, err, "startup")
	require.Nil(t, blocked, "startup")
	bound, err := netip.ParseAddrPort(d.Status(ctx).DNS)
	require.NoError(t, err, "invalid DNS listener address")
	require.NotZero(t, bound.Port(), "invalid DNS listener address: %v", bound)
	checkPort := func(phase string, attempts int) {
		t.Helper()
		require.Equal(t, attempts, runner.applyCalls, "%s: restores", phase)
		for _, proto := range []string{"udp", "tcp"} {
			rule := fmt.Sprintf("-A %s -i %s -p %s -m %s --dport 53 -j REDIRECT --to-ports %d\n",
				netfilter.ChainDNS, cfg.LAN.Interface, proto, proto, bound.Port())
			require.Contains(t, runner.restoreInput, rule, "%s: missing DNS redirect", phase)
		}
	}
	checkPort("startup", 1)

	next := d.Config()
	next.DNS.BypassSources = []string{"192.0.2.53"}
	require.NoError(t, d.Apply(ctx, next))
	checkPort("apply", 2)

	const ip = "192.0.2.10"
	arp := fmt.Sprintf("IP address HW type Flags HW address Mask Device\n%s 0x1 0x2 %s * %s\n", ip, mac, cfg.LAN.Interface)
	require.NoError(t, os.WriteFile(d.opt.ARPPath, []byte(arp), 0o600))
	d.watch(ctx)
	checkPort("watchdog", 3)
	require.Contains(t, runner.restoreInput, "-s "+ip+"/32", "watchdog did not rebuild the plan with the discovered client")
}

func TestFirewallRecoveryRetriesWhenRulesDisappearDuringVerification(t *testing.T) {
	d, runner := eventDaemon(t, time.Hour)
	runner.dropAfterInsert = true
	var logs bytes.Buffer
	d.log = slog.New(slog.NewTextHandler(&logs, nil))
	d.checkFirewallEvent(context.Background(), "netfilter_hook")

	entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
	require.Equal(t, 2, runner.applyCalls, "transient rebuild reported failure")
	require.Len(t, entries, 1, "transient rebuild reported failure: audit=%+v", entries)
	require.Equal(t, "Interception rules restored", entries[0].Action, "transient rebuild reported failure")
	require.Empty(t, logs.String(), "transient rebuild reported failure")
}

func TestFirewallRecoveryDoesNotRetryUnrelatedInsertFailure(t *testing.T) {
	d, runner := eventDaemon(t, time.Hour)
	runner.insertErr = &exec.Error{Name: "iptables", Err: exec.ErrNotFound}
	d.checkFirewallEvent(t.Context(), "netfilter_hook")

	entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
	require.Len(t, entries, 1, "missing recovery evidence: %+v", entries)
	require.NotNil(t, entries[0].Firewall, "missing recovery evidence: %+v", entries)
	event := entries[0].Firewall
	require.Equal(t, 1, runner.applyCalls, "unrelated jump insertion failure should be reported without reinstalling")
	require.Equal(t, "apply_failed", event.Outcome, "unrelated jump insertion failure should be reported without reinstalling: %+v", event)
	require.NotNil(t, event.Insert, "unrelated jump insertion failure should be reported without reinstalling: %+v", event)
	require.Equal(t, "execution_failed", event.Insert.Reason, "unrelated jump insertion failure should be reported without reinstalling: %+v", event)
	require.Equal(t, netfilter.ChainTCP, event.Insert.Target, "unrelated jump insertion failure should be reported without reinstalling: %+v", event)
	require.Nil(t, event.After, "unrelated jump insertion failure should be reported without reinstalling: %+v", event)
}

func TestFirewallRetryApplyFailureHasNoStaleVerification(t *testing.T) {
	d, runner := eventDaemon(t, time.Hour)
	runner.dropAfterInsert = true
	runner.applyErrAt = 2
	runner.applyErr = errors.New("synthetic retry contention")
	d.checkFirewallEvent(context.Background(), "netfilter_hook")

	entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
	require.Len(t, entries, 1, "missing recovery evidence: %+v", entries)
	require.NotNil(t, entries[0].Firewall, "missing recovery evidence: %+v", entries)
	event := entries[0].Firewall
	require.Equal(t, "apply_failed", event.Outcome, "retry mixed evidence from different attempts: %+v", event)
	require.Equal(t, runner.applyErr.Error(), event.ApplyError, "retry mixed evidence from different attempts: %+v", event)
	require.Nil(t, event.After, "retry mixed evidence from different attempts: %+v", event)
	require.Equal(t, 0, d.restored, "retry mixed evidence from different attempts: %+v", event)
}

func TestWatchdogRetriesFailedNeighborUpdate(t *testing.T) {
	ctx := context.Background()
	d, runner := eventDaemon(t, time.Hour)
	d.opt.RuleSetDir = t.TempDir()
	d.opt.ConfigPath = filepath.Join(t.TempDir(), "config.yaml")
	cfg := &model.Config{}
	cfg.Defaults()
	cfg.DNS.Listen = "127.0.0.1:0"
	cfg.Intercept.TCPPort = freeRedirectTCPPort(t)
	d.planOn = false
	require.NoError(t, d.Apply(ctx, cfg))
	t.Cleanup(d.shutdown)

	// Address discovery changes the plan, but old entry jumps remain healthy.
	d.neighbors = devices.Neighbors{Unique: map[string]devices.ARPBinding{"00:11:22:33:44:55": {IP: netip.MustParseAddr("192.0.2.10")}}}
	runner.applyErr = errors.New("synthetic update contention")
	d.watch(ctx)
	require.Equal(t, 2, runner.applyCalls, "failed update must leave old entry jumps present")
	require.False(t, runner.missing, "failed update must leave old entry jumps present")
	runner.applyErr = nil
	d.watch(ctx)
	entries := d.Journal(journal.Audit).Find(journal.Query{Filters: map[string]string{"target": "firewall"}}, nil).Entries
	require.Equal(t, 3, runner.applyCalls, "unchanged neighbors prevented retry")
	require.Len(t, entries, 1, "unchanged neighbors prevented retry: events=%+v", entries)
	require.NotNil(t, entries[0].Firewall, "unchanged neighbors prevented retry: events=%+v", entries)
	require.Equal(t, "restored", entries[0].Firewall.Outcome, "unchanged neighbors prevented retry: events=%+v", entries)
}

func TestWatchdogRetriesClientRuleSetWrite(t *testing.T) {
	ctx := context.Background()
	d, runner := eventDaemon(t, time.Hour)
	t.Cleanup(d.shutdown)
	d.opt.RuleSetDir = t.TempDir()
	d.cfg.LAN.Interface = "lan0"
	d.cfg.Intercept.TCPPort = freeRedirectTCPPort(t)
	d.cfg.Clients = []model.Client{{MAC: "02:00:00:00:00:01", Mode: model.ModeSplit}}
	_, err := d.compileLocked(nil)
	require.NoError(t, err)
	path := filepath.Join(d.opt.RuleSetDir, "clients-split.json")
	// A directory at the destination prevents the atomic publication.
	require.NoError(t, os.Remove(path))
	require.NoError(t, os.Mkdir(path, 0700))
	const ip = "192.0.2.10"
	arp := "IP address HW type Flags HW address Mask Device\n" + ip + " 0x1 0x2 02:00:00:00:00:01 * lan0\n"
	require.NoError(t, os.WriteFile(d.opt.ARPPath, []byte(arp), 0600))
	runner.missing = false
	d.watch(ctx)
	require.Equal(t, 0, runner.applyCalls, "installed firewall before writing client rule-set")
	require.NoError(t, os.Remove(path))
	d.watch(ctx)
	data, err := os.ReadFile(path)
	require.NoError(t, err, "client rule-set did not converge after write failure")
	require.Contains(t, string(data), ip+"/32", "client rule-set did not converge after write failure")
	require.Equal(t, 1, runner.applyCalls, "firewall did not install the new client address")
	require.Contains(t, runner.restoreInput, ip, "firewall did not install the new client address")
	d.watch(ctx)
	require.Equal(t, 1, runner.applyCalls, "reapplied firewall for unchanged neighbors")
}

func TestWatchdogDirectSourceConflictConverges(t *testing.T) {
	holdMemoryLimit(t)
	const (
		pin     = "198.51.100.42"
		learned = "198.51.100.43"
		mac     = "02:00:00:00:00:02"
		source  = "192.0.2.78"
	)
	runner := &watchdogRunner{missing: true}
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), runner)
	t.Cleanup(d.shutdown)
	d.readDirectSources = func() ([]DirectSourceAddress, error) {
		return []DirectSourceAddress{{Address: source, Interface: "wan0"}}, nil
	}
	cfg := quietConfig(t)
	cfg.LAN.Interface = "lan0"
	cfg.Clients = []model.Client{
		{MAC: "02:00:00:00:00:01", IP: pin, Mode: model.ModeSplit},
		{MAC: mac, Mode: model.ModeSplit, DirectSourceIPv4: source},
	}
	setARP := func(ip string) {
		t.Helper()
		raw := "IP address HW type Flags HW address Mask Device\n" + ip + " 0x1 0x2 " + mac + " * lan0\n"
		require.NoError(t, os.WriteFile(d.opt.ARPPath, []byte(raw), 0600))
	}
	route := func(ip string) string { return watchdogTCPRoute(t, d, ip) }
	setARP(learned)
	require.NoError(t, d.Apply(t.Context(), cfg))
	revision := d.Config().Revision
	bound := route(learned)
	require.True(t, d.apply.activeRouteMetadata.Load().directLeaves[bound], "precondition: learned client must use bound Direct, learned route: %q", bound)
	require.Equal(t, "direct", route(pin), "precondition: pinned client must use system")
	refresh := func(ip string) {
		t.Helper()
		old := d.eng.Generation()
		setARP(ip)
		d.watch(t.Context())
		require.True(t, d.eng.Generation() != old, "watchdog did not accept the neighbor update for %s while keeping the pinned IPv4 intercepted", ip)
		require.Equal(t, ip, d.neighbors.Unique[mac].IP.String(), "watchdog did not accept the neighbor update for %s while keeping the pinned IPv4 intercepted", ip)
		require.False(t, d.dependenciesPending, "watchdog did not accept the neighbor update for %s while keeping the pinned IPv4 intercepted", ip)
		require.True(t, d.planOn, "watchdog did not accept the neighbor update for %s while keeping the pinned IPv4 intercepted", ip)
		require.False(t, runner.missing, "watchdog did not accept the neighbor update for %s while keeping the pinned IPv4 intercepted", ip)
		require.Contains(t, runner.restoreInput, "-s "+pin+"/32 -p tcp -j REDIRECT", "watchdog did not accept the neighbor update for %s while keeping the pinned IPv4 intercepted", ip)
		require.Equal(t, revision, d.Config().Revision, "watchdog did not accept the neighbor update for %s while keeping the pinned IPv4 intercepted", ip)
	}
	refresh(pin)
	assert.Equal(t, "reject", route(pin), "conflicting IPv4 on the running core")
	refresh(learned)
	require.Equal(t, "direct", route(pin), "normal routing did not return after conflict cleared")
	require.Equal(t, bound, route(learned), "normal routing did not return after conflict cleared")
}

// watchdogTCPRoute inspects the route the running core selects for a public destination.
func watchdogTCPRoute(t *testing.T, d *Daemon, ip string) string {
	t.Helper()
	_, ctx, ok := d.eng.Outbound("direct")
	require.True(t, ok, "no running core")
	router := service.FromContext[adapter.Router](ctx)
	require.NotNil(t, router, "no router on the running core")
	md := adapter.InboundContext{
		Inbound:     "tcp-in",
		Source:      M.Socksaddr{Addr: netip.MustParseAddr(ip)},
		Destination: M.Socksaddr{Addr: netip.MustParseAddr("203.0.113.10"), Port: 80},
		Network:     "tcp",
	}
	for _, r := range router.Rules() {
		md.ResetRuleCache()
		if adapter.IsFinalAction(r.Action()) && r.Match(&md) {
			if action, ok := r.Action().(*rule.RuleActionRoute); ok {
				return action.Outbound
			}
			return r.Action().Type()
		}
	}
	return ""
}

func TestWatchdogBoundMembershipReplacesCoreAndRejectsFailedUpdate(t *testing.T) {
	const mac, source = "02:00:00:00:00:01", "192.0.2.78"
	d, runner := eventDaemon(t, time.Hour)
	t.Cleanup(d.shutdown)
	d.opt.RuleSetDir = t.TempDir()
	d.opt.ConfigPath = filepath.Join(t.TempDir(), "config.yaml")
	d.readDirectSources = func() ([]DirectSourceAddress, error) {
		return []DirectSourceAddress{{Address: source, Interface: "wan0"}}, nil
	}
	cfg := quietConfig(t)
	cfg.LAN.Interface = "lan0"
	cfg.Networks = []model.Network{{Name: "LAN", CIDR: "198.51.100.0/24", Mode: model.ModeSplit}}
	cfg.Clients = []model.Client{{MAC: mac}}
	cfg.NDMSProfiles = []model.NDMSProfile{{ID: "limited"}}
	cfg.Groups = []model.Group{{Name: "Bank", Target: model.TargetDirect, Entries: []string{"bank.test"}, NDMSProfiles: []string{"limited"}}}
	snapshot, reason := ndmsSnapshot{}, ndmsRead
	d.readNDMS = func(context.Context) (ndmsSnapshot, string) { return snapshot, reason }
	setARP := func(ip string) {
		t.Helper()
		raw := "IP address HW type Flags HW address Mask Device\n" + ip + " 0x1 0x2 " + mac + " * lan0\n"
		require.NoError(t, os.WriteFile(d.opt.ARPPath, []byte(raw), 0600))
	}
	setARP("198.51.100.33")
	d.planOn = false
	require.NoError(t, d.Apply(t.Context(), cfg))
	watched := filepath.Join(d.opt.RuleSetDir, "clients-split.json")
	before, err := os.ReadFile(watched)
	require.NoError(t, err, "ordinary watched class")
	require.Contains(t, string(before), "198.51.100.33/32", "ordinary watched class")
	old := d.eng.Generation()
	setARP("198.51.100.34")
	d.neighborUpdatePending = true // make Apply rescan before constructing the inline candidate
	draft := *cfg
	draft.Clients = slices.Clone(cfg.Clients)
	draft.Clients[0].DirectSourceIPv4 = source
	require.NoError(t, d.Apply(t.Context(), &draft))
	after, err := os.ReadFile(watched)
	require.NoError(t, err, "enabling binding rewrote the previous generation's watched class")
	require.Equal(t, before, after, "enabling binding rewrote the previous generation's watched class")
	require.True(t, d.eng.Generation() != old, "enabling source binding did not replace the ordinary core")

	old = d.eng.Generation()
	setARP("198.51.100.35")
	runner.onRestore = func(context.Context) {
		assert.True(t, d.eng.Generation() != old, "watchdog started installing the new firewall plan on the old bound core")
	}
	d.watch(t.Context())
	runner.onRestore = nil
	require.True(t, d.eng.Generation() != old, "ARP membership did not swap the bound core before accepting the new source plan")
	require.Contains(t, runner.restoreInput, "198.51.100.35/32", "ARP membership did not swap the bound core before accepting the new source plan")
	old = d.eng.Generation()
	reason = ""
	snapshot = ndmsSnapshot{policies: []NDMSPolicy{{ID: "limited"}}, hosts: map[string]string{mac: "limited"}}
	d.watch(t.Context())
	require.True(t, d.eng.Generation() != old, "NDMS membership did not swap the bound core before accepting the new overlay")
	require.Equal(t, "limited", d.ndms.accepted.members[mac], "NDMS membership did not swap the bound core before accepting the new overlay")

	// Force the candidate to fail opening its listener after the old
	// generation has closed. The new ARP address must not be installed.
	conflict, err := net.Listen("tcp4", "0.0.0.0:0")
	require.NoError(t, err)
	defer conflict.Close()
	port := d.cfg.Intercept.TCPPort
	d.cfg.Intercept.TCPPort = uint16(conflict.Addr().(*net.TCPAddr).Port)
	setARP("198.51.100.36")
	previous := runner.applyCalls
	for range 2 { // normal update and topology retry
		d.watch(t.Context())
		_, _, running := d.eng.Outbound("direct")
		require.False(t, running, "listener conflict unexpectedly left a running core")
		require.Equal(t, "198.51.100.35", d.neighbors.Unique[mac].IP.String(), "failed bound update advanced plan or stopped interception")
		require.Equal(t, previous, runner.applyCalls, "failed bound update advanced plan or stopped interception")
		require.Equal(t, port, d.plan.TCPPort, "failed bound update advanced plan or stopped interception")
		require.True(t, d.dependenciesPending, "failed bound update advanced plan or stopped interception")
		require.True(t, d.planOn, "failed bound update advanced plan or stopped interception")
		require.False(t, runner.missing, "failed bound update advanced plan or stopped interception")
		require.True(t, d.eng.SourceQuarantined(netip.MustParseAddr("198.51.100.35")), "failed bound update advanced plan or stopped interception")
	}
	d.cfg.Intercept.TCPPort = port
	runner.onRestore = func(context.Context) {
		assert.True(t, d.eng.SourceQuarantined(netip.MustParseAddr("198.51.100.35")), "membership quarantine ended before the recovered plan was installed")
	}
	d.watch(t.Context())
	runner.onRestore = nil
	require.False(t, d.dependenciesPending, "bound update did not recover and install the new source after the port conflict cleared")
	require.Equal(t, "198.51.100.36", d.neighbors.Unique[mac].IP.String(), "bound update did not recover and install the new source after the port conflict cleared")
	require.Contains(t, runner.restoreInput, "198.51.100.36/32", "bound update did not recover and install the new source after the port conflict cleared")
	require.False(t, d.eng.SourceQuarantined(netip.MustParseAddr("198.51.100.35")), "bound update did not recover and install the new source after the port conflict cleared")
}

func TestWatchdogQuarantinesRetiredNDMSBindingUntilLatestOverlayRecovers(t *testing.T) {
	holdMemoryLimit(t)
	t.Run("fresh", func(t *testing.T) { testWatchdogQuarantinesRetiredNDMSBinding(t, false) })
	t.Run("pending_unrelated_update", func(t *testing.T) { testWatchdogQuarantinesRetiredNDMSBinding(t, true) })
}

func testWatchdogQuarantinesRetiredNDMSBinding(t *testing.T, pending bool) {
	t.Helper()
	const owner, other = "02:00:00:00:00:01", "02:00:00:00:00:02"
	const source, ownerIP, otherIP = "192.0.2.78", "198.51.100.35", "198.51.100.40"
	runner := &watchdogRunner{missing: true}
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), runner)
	t.Cleanup(d.shutdown)
	d.readDirectSources = func() ([]DirectSourceAddress, error) {
		return []DirectSourceAddress{{Address: source, Interface: "wan0"}}, nil
	}
	cfg := quietConfig(t)
	cfg.LAN.Interface = "lan0"
	cfg.NDMSProfiles = []model.NDMSProfile{{ID: "limited"}}
	cfg.Groups = []model.Group{{Name: "Bank", Target: model.TargetDirect, Entries: []string{"bank.test"}, NDMSProfiles: []string{"limited"}}}
	cfg.Clients = []model.Client{
		{MAC: owner, IP: ownerIP, DirectSourceIPv4: source},
		{MAC: other, IP: otherIP},
		{MAC: "02:00:00:00:00:03", Mode: model.ModeSplit},
	}
	cfg.Connections = []model.Connection{{
		ID: "test-outbound", Name: "Test", Type: model.ConnSingBox,
		Outbound: map[string]any{"type": "socks", "server": "192.0.2.20", "server_port": 1080},
	}}
	snapshot := ndmsSnapshot{policies: []NDMSPolicy{{ID: "limited"}}, hosts: map[string]string{owner: "limited"}}
	reason := ""
	d.readNDMS = func(context.Context) (ndmsSnapshot, string) { return snapshot, reason }
	d.ndms.observe(snapshot, reason)
	require.NoError(t, d.Apply(t.Context(), cfg))
	old := d.eng.Generation()
	applies := runner.applyCalls
	require.True(t, d.apply.activeRouteMetadata.Load().directLeaves[watchdogTCPRoute(t, d, ownerIP)], "precondition: accepted NDMS policy must bind the owner")
	if pending {
		raw := d.cfg.Connections[0].Outbound
		raw["type"] = "invalid-test-outbound"
		arp := "IP address HW type Flags HW address Mask Device\n198.51.100.41 0x1 0x2 02:00:00:00:00:03 * lan0\n"
		require.NoError(t, os.WriteFile(d.opt.ARPPath, []byte(arp), 0600))
		d.watch(t.Context())
		require.True(t, d.dependenciesPending, "precondition: unrelated address update must leave only dependency retry pending")
		require.True(t, d.eng.Generation() == old, "precondition: unrelated address update must leave only dependency retry pending")
		require.False(t, d.eng.SourceQuarantined(netip.MustParseAddr(ownerIP)), "precondition: unrelated address update must leave only dependency retry pending")
		require.Equal(t, applies, runner.applyCalls, "precondition: unrelated address update must leave only dependency retry pending")
		require.False(t, runner.missing, "precondition: unrelated address update must leave only dependency retry pending")
	}
	// The invalid binding is dormant in the accepted overlay. Only the
	// latest overlay activates it, thus only that core fails construction.
	d.cfg.Clients[1].DirectSourceIPv4 = "invalid-test-address"
	snapshot.hosts = map[string]string{other: "limited"}
	d.watch(t.Context())
	require.True(t, d.eng.SourceQuarantined(netip.MustParseAddr(ownerIP)), "failed replacement did not fence the polled withdrawal without accepting it")
	require.Equal(t, "limited", d.ndms.accepted.members[owner], "failed replacement did not fence the polled withdrawal without accepting it")
	reason = ndmsRead // subsequent polls are unavailable, not a return to the accepted policy
	d.watch(t.Context())
	reason = ""
	snapshot = ndmsSnapshot{policies: []NDMSPolicy{{ID: "different"}}, hosts: map[string]string{owner: "different"}}
	d.watch(t.Context())
	require.True(t, d.eng.Generation() == old, "retry reopened the stale binding rather than retaining the active core and quarantine")
	require.True(t, d.eng.SourceQuarantined(netip.MustParseAddr(ownerIP)), "retry reopened the stale binding rather than retaining the active core and quarantine")
	require.False(t, d.eng.SourceQuarantined(netip.MustParseAddr(otherIP)), "retry reopened the stale binding rather than retaining the active core and quarantine")
	require.True(t, d.dependenciesPending, "retry reopened the stale binding rather than retaining the active core and quarantine")
	require.Equal(t, "limited", d.ndms.accepted.members[owner], "retry reopened the stale binding rather than retaining the active core and quarantine")
	require.Equal(t, applies, runner.applyCalls, "retry reopened the stale binding rather than retaining the active core and quarantine")
	require.False(t, runner.missing, "retry reopened the stale binding rather than retaining the active core and quarantine")
	d.cfg.Clients[1].DirectSourceIPv4 = source
	d.cfg.Connections[0].Outbound["type"] = "socks"
	runner.onRestore = func(context.Context) {
		assert.Equal(t, "limited", d.ndms.accepted.members[owner], "NDMS withdrawal promoted or quarantine removed before firewall installation")
		assert.True(t, d.eng.SourceQuarantined(netip.MustParseAddr(ownerIP)), "NDMS withdrawal promoted or quarantine removed before firewall installation")
	}
	if pending {
		runner.applyErr = errors.New("synthetic NDMS firewall restore failure")
		d.watch(t.Context())
		applies++
		require.Equal(t, "limited", d.ndms.accepted.members[owner], "failed firewall installation accepted the overlay or reopened the retired address")
		require.True(t, d.eng.SourceQuarantined(netip.MustParseAddr(ownerIP)), "failed firewall installation accepted the overlay or reopened the retired address")
		runner.applyErr = nil
	}
	d.watch(t.Context())
	runner.onRestore = nil
	require.True(t, d.eng.Generation() != old, "recovery did not install the most recent complete NDMS overlay")
	require.False(t, d.eng.SourceQuarantined(netip.MustParseAddr(ownerIP)), "recovery did not install the most recent complete NDMS overlay")
	require.False(t, d.dependenciesPending, "recovery did not install the most recent complete NDMS overlay")
	require.Equal(t, "limited", d.ndms.accepted.members[other], "recovery did not install the most recent complete NDMS overlay")
	require.Empty(t, d.ndms.accepted.members[owner], "recovery did not install the most recent complete NDMS overlay")
	require.Equal(t, applies+1, runner.applyCalls, "recovery did not install the most recent complete NDMS overlay")
	require.False(t, runner.missing, "recovery did not install the most recent complete NDMS overlay")
}

func TestWatchdogQuarantinesStaleBindingWhenFirewallBudgetRejectsCandidate(t *testing.T) {
	holdMemoryLimit(t)
	t.Run("bound_client", func(t *testing.T) { testWatchdogQuarantinesBudgetRejection(t, false) })
	t.Run("system_override", func(t *testing.T) { testWatchdogQuarantinesBudgetRejection(t, true) })
}

func testWatchdogQuarantinesBudgetRejection(t *testing.T, systemOverride bool) {
	t.Helper()
	const owner, stable, replacement = "02:00:00:00:00:02", "02:00:00:00:00:03", "02:00:00:00:00:04"
	const source, oldIP, newIP, stableIP = "192.0.2.78", "198.19.100.35", "198.19.100.36", "198.19.100.38"
	runner := &watchdogRunner{missing: true}
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), runner)
	t.Cleanup(d.shutdown)
	d.readDirectSources = func() ([]DirectSourceAddress, error) {
		return []DirectSourceAddress{{Address: source, Interface: "wan0"}}, nil
	}
	cfg := quietConfig(t)
	cfg.LAN.Interface = "br0"
	cfg.LAN.AdditionalInterfaces = []string{"br1"}
	cfg.DNS.Listen = "0.0.0.0:0"
	cfg.Networks = []model.Network{{Name: "LAN", CIDR: "198.18.0.0/15", Mode: model.ModeSplit}}
	cfg.Clients = []model.Client{
		{MAC: budgetClientMAC, Mode: model.ModeOff},
		{MAC: owner, Mode: model.ModeSplit, DirectSourceIPv4: source},
		{MAC: stable, Mode: model.ModeSplit, DirectSourceIPv4: source},
	}
	if systemOverride {
		cfg.Networks = append([]model.Network{{Name: "Bound", CIDR: "198.19.100.32/29", Mode: model.ModeSplit, DirectSourceIPv4: source}}, cfg.Networks...)
		cfg.Clients[1].DirectSourceIPv4, cfg.Clients[2].DirectSourceIPv4 = "system", "system"
	}
	budgetARP, err := os.ReadFile(oversizedIngressARP(t))
	require.NoError(t, err)
	setARP := func(ip string, oversized bool) {
		t.Helper()
		base := "IP address HW type Flags HW address Mask Device\n"
		if oversized {
			base = string(budgetARP)
		}
		base += ip + " 0x1 0x2 " + owner + " * br0\n" + stableIP + " 0x1 0x2 " + stable + " * br0\n"
		if ip != oldIP {
			base += oldIP + " 0x1 0x2 " + replacement + " * br0\n"
		}
		require.NoError(t, os.WriteFile(d.opt.ARPPath, []byte(base), 0600))
	}
	setARP(oldIP, false)
	require.NoError(t, d.Apply(t.Context(), cfg))
	if systemOverride {
		require.Equal(t, "direct", watchdogTCPRoute(t, d, oldIP), "precondition: source override must suppress the bound subnet at the old address only")
		require.True(t, d.apply.activeRouteMetadata.Load().directLeaves[watchdogTCPRoute(t, d, newIP)], "precondition: source override must suppress the bound subnet at the old address only")
	}
	original, applies := d.eng.Generation(), runner.applyCalls
	accepted := d.plan.Render()
	assertRejected := func(wantFence bool) {
		t.Helper()
		d.watch(t.Context())
		require.True(t, d.eng.Generation() == original, "budget rejection did not keep accepted interception and the expected targeted quarantine (fenced=%v)", wantFence)
		require.True(t, d.neighborUpdatePending, "budget rejection did not keep accepted interception and the expected targeted quarantine (fenced=%v)", wantFence)
		require.True(t, d.planOn, "budget rejection did not keep accepted interception and the expected targeted quarantine (fenced=%v)", wantFence)
		require.False(t, runner.missing, "budget rejection did not keep accepted interception and the expected targeted quarantine (fenced=%v)", wantFence)
		require.Equal(t, applies, runner.applyCalls, "budget rejection did not keep accepted interception and the expected targeted quarantine (fenced=%v)", wantFence)
		require.Equal(t, accepted, d.plan.Render(), "budget rejection did not keep accepted interception and the expected targeted quarantine (fenced=%v)", wantFence)
		require.Equal(t, wantFence, d.eng.SourceQuarantined(netip.MustParseAddr(oldIP)), "budget rejection did not keep accepted interception and the expected targeted quarantine (fenced=%v)", wantFence)
		require.False(t, d.eng.SourceQuarantined(netip.MustParseAddr(stableIP)), "budget rejection did not keep accepted interception and the expected targeted quarantine (fenced=%v)", wantFence)
	}
	setARP(oldIP, true)
	assertRejected(false)
	setARP(newIP, true)
	assertRejected(true) // normal neighbor update rejects before applying the core
	assertRejected(true) // topology retry must not detach the accepted firewall
	setARP(newIP, false)
	d.watch(t.Context())
	route := watchdogTCPRoute(t, d, oldIP)
	correctRoute := route == "direct"
	if systemOverride {
		correctRoute = d.apply.activeRouteMetadata.Load().directLeaves[route]
	}
	require.True(t, d.eng.Generation() != original, "repair did not install the new ownership and clear its quarantine")
	require.False(t, d.eng.SourceQuarantined(netip.MustParseAddr(oldIP)), "repair did not install the new ownership and clear its quarantine")
	require.True(t, correctRoute, "repair did not install the new ownership and clear its quarantine")
	require.False(t, d.dependenciesPending, "repair did not install the new ownership and clear its quarantine")
	require.False(t, runner.missing, "repair did not install the new ownership and clear its quarantine")
	require.Equal(t, applies+1, runner.applyCalls, "repair did not install the new ownership and clear its quarantine")
}

func TestWatchdogFailsClosedOnStaleBoundMembershipBeforeCoreSwap(t *testing.T) {
	holdMemoryLimit(t)
	const (
		owner       = "02:00:00:00:00:01"
		other       = "02:00:00:00:00:02"
		source      = "192.0.2.78"
		acceptedIP  = "198.51.100.35"
		reassigned  = "198.51.100.36"
		otherIP     = "198.51.100.40"
		nextOtherIP = "198.51.100.41"
	)
	for _, tc := range []struct {
		name           string
		pending        bool
		systemOverride bool
	}{
		{name: "watchdog"},
		{name: "topology_retry", pending: true},
		{name: "system_override", systemOverride: true},
		{name: "system_override_topology_retry", pending: true, systemOverride: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			runner := &watchdogRunner{missing: true}
			d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), runner)
			d.log = slog.New(slog.NewTextHandler(&logs, nil))
			t.Cleanup(d.shutdown)
			d.readDirectSources = func() ([]DirectSourceAddress, error) {
				return []DirectSourceAddress{{Address: source, Interface: "wan0"}}, nil
			}
			cfg := quietConfig(t)
			cfg.LAN.Interface = "lan0"
			cfg.Clients = []model.Client{
				{MAC: owner, Mode: model.ModeSplit, DirectSourceIPv4: source},
				{MAC: other, Mode: model.ModeSplit},
			}
			if tc.systemOverride {
				cfg.Networks = []model.Network{{Name: "Bound", CIDR: "198.51.100.32/29", Mode: model.ModeSplit, DirectSourceIPv4: source}}
				cfg.Clients[0].DirectSourceIPv4 = "system"
			}
			cfg.Connections = []model.Connection{{
				ID: "test-outbound", Name: "Test", Type: model.ConnSingBox,
				Outbound: map[string]any{"type": "socks", "server": "192.0.2.20", "server_port": 1080},
			}}
			setARP := func(ownerIP, otherIP string) {
				t.Helper()
				raw := "IP address HW type Flags HW address Mask Device\n" +
					ownerIP + " 0x1 0x2 " + owner + " * lan0\n" +
					otherIP + " 0x1 0x2 " + other + " * lan0\n"
				require.NoError(t, os.WriteFile(d.opt.ARPPath, []byte(raw), 0600))
			}
			setARP(acceptedIP, otherIP)
			require.NoError(t, d.Apply(t.Context(), cfg))
			oldRoute := watchdogTCPRoute(t, d, acceptedIP)
			bound := oldRoute
			if tc.systemOverride {
				bound = watchdogTCPRoute(t, d, reassigned)
				require.Equal(t, "direct", oldRoute, "precondition: explicit system override must suppress the subnet binding")
			}
			require.True(t, d.apply.activeRouteMetadata.Load().directLeaves[bound], "precondition: bound and ordinary clients did not have distinct routes, bound=%q", bound)
			require.Equal(t, "direct", watchdogTCPRoute(t, d, otherIP), "precondition: bound and ordinary clients did not have distinct routes, bound=%q", bound)
			old := d.eng.Generation()
			applies := runner.applyCalls
			// Inject a construction error after compilation, before sing-box
			// closes the old listener. A port conflict fails too late.
			raw := d.cfg.Connections[0].Outbound
			raw["type"] = "invalid-test-outbound"
			assertFailedUpdate := func() {
				t.Helper()
				logs.Reset()
				d.watch(t.Context())
				require.Contains(t, logs.String(), "sing-box configuration:", "candidate did not fail before the core swap")
				require.Contains(t, logs.String(), "invalid-test-outbound", "candidate did not fail before the core swap")
				require.True(t, d.dependenciesPending, "failed update did not keep accepted interception pending retry")
				require.Equal(t, acceptedIP, d.neighbors.Unique[owner].IP.String(), "failed update did not keep accepted interception pending retry")
				require.True(t, d.planOn, "failed update did not keep accepted interception pending retry")
				require.False(t, runner.missing, "failed update did not keep accepted interception pending retry")
				require.Equal(t, applies, runner.applyCalls, "failed update did not keep accepted interception pending retry")
			}
			if tc.pending {
				setARP(acceptedIP, nextOtherIP)
				assertFailedUpdate()
				require.True(t, d.eng.Generation() == old, "an unrelated failed address update disrupted the bound client")
				require.Equal(t, oldRoute, watchdogTCPRoute(t, d, acceptedIP), "an unrelated failed address update disrupted the bound client")
				require.False(t, d.eng.SourceQuarantined(netip.MustParseAddr(acceptedIP)), "an unrelated failed address update disrupted the bound client")
				require.False(t, d.eng.SourceQuarantined(netip.MustParseAddr(otherIP)), "an unrelated failed address update disrupted the bound client")
			}
			setARP(reassigned, acceptedIP)
			for range 2 {
				assertFailedUpdate()
				require.True(t, d.eng.Generation() == old, "failed replacement did not quarantine only the reassigned address on the running core")
				require.True(t, d.eng.SourceQuarantined(netip.MustParseAddr(acceptedIP)), "failed replacement did not quarantine only the reassigned address on the running core")
				require.False(t, d.eng.SourceQuarantined(netip.MustParseAddr(reassigned)), "failed replacement did not quarantine only the reassigned address on the running core")
				require.False(t, d.eng.SourceQuarantined(netip.MustParseAddr(otherIP)), "failed replacement did not quarantine only the reassigned address on the running core")
			}
			runner.missing = true
			d.checkFirewallEvent(t.Context(), "netfilter_hook")
			require.False(t, runner.missing, "firewall reload did not repair the accepted plan while retaining the source fence")
			require.Equal(t, applies+1, runner.applyCalls, "firewall reload did not repair the accepted plan while retaining the source fence")
			require.NotContains(t, runner.restoreInput, reassigned+"/32", "firewall reload did not repair the accepted plan while retaining the source fence")
			require.True(t, d.eng.Generation() == old, "firewall reload did not repair the accepted plan while retaining the source fence")
			require.True(t, d.eng.SourceQuarantined(netip.MustParseAddr(acceptedIP)), "firewall reload did not repair the accepted plan while retaining the source fence")
			applies++
			raw["type"] = "socks"
			d.watch(t.Context())
			require.False(t, d.dependenciesPending, "retry did not recover and install the new ownership")
			require.False(t, d.eng.SourceQuarantined(netip.MustParseAddr(acceptedIP)), "retry did not recover and install the new ownership")
			require.True(t, d.planOn, "retry did not recover and install the new ownership")
			require.False(t, runner.missing, "retry did not recover and install the new ownership")
			require.Equal(t, applies+1, runner.applyCalls, "retry did not recover and install the new ownership")
			require.Equal(t, reassigned, d.neighbors.Unique[owner].IP.String(), "retry did not recover and install the new ownership")
			require.Equal(t, acceptedIP, d.neighbors.Unique[other].IP.String(), "retry did not recover and install the new ownership")
			wantAtOld, wantAtNew := "direct", bound
			if tc.systemOverride {
				wantAtOld, wantAtNew = bound, "direct"
			}
			require.Equal(t, wantAtOld, watchdogTCPRoute(t, d, acceptedIP), "source routes after recovery")
			require.Equal(t, wantAtNew, watchdogTCPRoute(t, d, reassigned), "source routes after recovery")
		})
	}
}

func TestWatchdogDropsDiscoveryCanceledBeforeReconciliation(t *testing.T) {
	d, runner := eventDaemon(t, time.Hour)
	runner.missing = false
	accepted := []NDMSPolicy{{ID: "previous", Name: "Previous"}}
	d.readNDMS = func(context.Context) (ndmsSnapshot, string) {
		return ndmsSnapshot{policies: accepted}, ""
	}
	d.watch(t.Context())

	polled := make(chan struct{})
	d.readNDMS = func(context.Context) (ndmsSnapshot, string) {
		close(polled)
		return ndmsSnapshot{policies: []NDMSPolicy{{ID: "late", Name: "Late"}}}, ""
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	d.mu.Lock()
	go func() {
		defer close(done)
		d.watch(ctx)
	}()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	var polledWhileLocked bool
	select {
	case <-polled:
		polledWhileLocked = true
	case <-deadline.C:
	}
	cancel()
	d.mu.Unlock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "canceled watchdog did not return after releasing the management lock")
	}
	require.True(t, polledWhileLocked, "management lock prevented NDMS discovery")
	status := d.NDMSPolicy()
	require.Equal(t, "ready", status.State, "canceled discovery replaced the previous catalog: %+v", status)
	require.Equal(t, accepted, status.Policies, "canceled discovery replaced the previous catalog: %+v", status)
}

func TestWatchdogKeepsDiscoveryDuringManagementOnlyCleanup(t *testing.T) {
	d, runner := eventDaemon(t, time.Hour)
	d.apply.startupBlocked = make(chan struct{})
	d.apply.startupFirewallCleanupPending = true
	d.planDetachPending = true
	runner.missing = false
	policies := []NDMSPolicy{{ID: "management", Name: "Management"}}
	d.readNDMS = func(context.Context) (ndmsSnapshot, string) {
		return ndmsSnapshot{policies: policies}, ""
	}
	var ready int
	d.opt.OnStartupBlocked = func() {
		ready++
		assert.True(t, runner.missing, "management readiness preceded removal of stale interception")
	}
	d.watch(t.Context())
	d.watch(t.Context())

	status := d.NDMSPolicy()
	require.Equal(t, "ready", status.State, "management-only watchdog did not publish discovery: %+v", status)
	require.Equal(t, policies, status.Policies, "management-only watchdog did not publish discovery: %+v", status)
	require.Equal(t, 1, ready, "management-only cleanup did not remove interception once")
	require.Equal(t, 0, runner.applyCalls, "management-only cleanup did not remove interception once")
	require.True(t, runner.missing, "management-only cleanup did not remove interception once")
}

func TestWatchdogRetriesPendingRollbackBeforeActiveTopology(t *testing.T) {
	d, runner := eventDaemon(t, time.Hour)
	d.readNDMS = nil
	previous := *d.cfg
	previous.LAN.Interface = "previous-lan"
	d.apply.rollbackPending = &previous
	var interfaces []string
	d.readTopology = func(cfg *model.Config) (topology.Topology, error) {
		interfaces = append(interfaces, cfg.LAN.Interface)
		return topology.Topology{}, errors.New("synthetic previous LAN unavailable")
	}
	var logs bytes.Buffer
	d.log = slog.New(slog.NewTextHandler(&logs, nil))
	d.watch(t.Context())
	d.watch(t.Context())
	require.Equal(t, []string{"previous-lan", "previous-lan"}, interfaces, "watchdog bypassed the pending rollback")
	require.Equal(t, 0, runner.applyCalls, "watchdog bypassed the pending rollback")
	require.Equal(t, 2, strings.Count(logs.String(), "msg=\"retry previous configuration\""), "missing diagnostics for unavailable rollback topology: %s", &logs)
}

const (
	watchdogMAC        = "02:00:00:00:00:01"
	watchdogOriginalIP = "192.0.2.10"
	watchdogMovedIP    = "192.0.2.11"
	watchdogClientName = "Station"
)

// watchdogAddressFixture starts an accepted core generation without wildcard listeners.
func watchdogAddressFixture(t *testing.T, withNDMS bool) (*Daemon, *watchdogRunner, func(string)) {
	t.Helper()
	holdMemoryLimit(t)
	cfg := &model.Config{}
	cfg.Defaults()
	cfg.LAN.Interface = "lan0"
	cfg.Intercept.Mode = model.InterceptRedirect
	cfg.Clients = []model.Client{{MAC: watchdogMAC, Name: watchdogClientName, Mode: model.ModeSplit}}
	cfg.Connections = []model.Connection{{
		ID: "synthetic", Name: "Synthetic", Type: model.ConnSingBox,
		Outbound: map[string]any{"type": "socks", "server": "192.0.2.20", "server_port": 1080},
	}}
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), runner)
	d.readNDMS = nil
	t.Cleanup(d.shutdown)
	if withNDMS {
		cfg.NDMSPolicy = "selected"
		cfg.Clients[0].Mode = model.ModeInherit
		d.ndms.observe(watchdogNDMSSnapshot("selected"), "")
		d.ndms.accepted, _ = d.ndms.candidate(cfg)
	}
	writeARP := func(ip string) {
		t.Helper()
		rows := "IP address HW type Flags HW address Mask Device\n" + ip + " 0x1 0x2 " + watchdogMAC + " * lan0\n"
		require.NoError(t, os.WriteFile(d.opt.ARPPath, []byte(rows), 0o600))
	}
	writeARP(watchdogOriginalIP)
	d.cfg = cfg
	d.live.Store(cfg)
	d.topology.Ingress.Interfaces = []string{"lan0"}
	d.neighbors = d.readNeighbors(d.topology.Ingress.Interfaces, false)
	out, err := d.compileLocked(nil)
	require.NoError(t, err)
	d.plan, d.planOn = out.Plan, true
	_, err = d.eng.ApplyCtx(t.Context(), []byte(`{"outbounds":[{"type":"direct","tag":"direct"}]}`))
	require.NoError(t, err)
	d.publishClientsLocked(time.Now())
	require.Equal(t, watchdogClientName, d.clientName(netip.MustParseAddr(watchdogOriginalIP)), "initial journal attribution")
	// Force construction (not compilation) to reject the candidate without
	// disturbing the active core or starting its wildcard listeners.
	d.cfg.Connections[0].Outbound["type"] = "invalid-test-outbound"
	return d, runner, writeARP
}

func watchdogNDMSSnapshot(hostPolicy string) ndmsSnapshot {
	return ndmsSnapshot{
		policies: []NDMSPolicy{{ID: "selected", Name: "Selected"}},
		hosts:    map[string]string{watchdogMAC: hostPolicy},
	}
}

func TestWatchdogInstallsOrdinaryAddressUpdateDespiteCoreRejection(t *testing.T) {
	d, runner, writeARP := watchdogAddressFixture(t, false)
	const before, after = watchdogOriginalIP, watchdogMovedIP
	var logs bytes.Buffer
	d.log = slog.New(slog.NewTextHandler(&logs, nil))
	generation, applies := d.eng.Generation(), runner.applyCalls
	writeARP(after)
	runner.onRestore = func(context.Context) {
		raw, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, "clients-split.json"))
		if assert.NoError(t, err, "restore preceded publication of the moved address") {
			assert.Contains(t, string(raw), after+"/32", "restore preceded publication of the moved address")
			assert.NotContains(t, string(raw), before+"/32", "restore preceded publication of the moved address")
		}
		entries := d.Journal(journal.Audit).Find(journal.Query{Filters: map[string]string{"target": "clients"}}, nil).Entries
		if assert.Len(t, entries, 1, "restore preceded the ordinary address audit: %+v", entries) {
			assert.Equal(t, "watchdog", entries[0].Actor, "restore preceded the ordinary address audit")
			assert.Contains(t, entries[0].Details, "added: "+after, "restore preceded the ordinary address audit")
		}
	}
	d.watch(t.Context())
	runner.onRestore = nil
	require.Equal(t, applies+1, runner.applyCalls, "core rejection prevented ordinary firewall update")
	require.Contains(t, runner.restoreInput, "-s "+after+"/32", "core rejection prevented ordinary firewall update")
	require.False(t, runner.missing, "core rejection prevented ordinary firewall update")
	require.True(t, d.eng.Generation() == generation, "rejected core replaced the previous generation")
	require.Contains(t, logs.String(), "msg=\"restart sing-box\"", "watchdog did not diagnose the rejected core")
	require.Contains(t, logs.String(), "invalid-test-outbound", "watchdog did not diagnose the rejected core")
	require.Empty(t, d.clientName(netip.MustParseAddr(before)), "journal attribution did not follow installed address")
	require.Equal(t, watchdogClientName, d.clientName(netip.MustParseAddr(after)), "journal attribution did not follow installed address")
	d.watch(t.Context())
	require.Equal(t, applies+1, runner.applyCalls, "watchdog reinstalled an already published address")

	writeARP(before)
	runner.applyErr = errors.New("synthetic restore failure")
	logs.Reset()
	d.watch(t.Context())
	require.Equal(t, applies+2, runner.applyCalls, "failed ordinary update disturbed the previously installed entry jump")
	require.False(t, runner.missing, "failed ordinary update disturbed the previously installed entry jump")
	require.Contains(t, logs.String(), "msg=\"rule update\"", "firewall failure was not diagnosed")
	require.Contains(t, logs.String(), "synthetic restore failure", "firewall failure was not diagnosed")
	runner.applyErr = nil
	d.watch(t.Context())
	require.Equal(t, applies+3, runner.applyCalls, "watchdog did not retry the pending firewall with unchanged ARP")
	require.Contains(t, runner.restoreInput, "-s "+before+"/32", "watchdog did not retry the pending firewall with unchanged ARP")
	require.False(t, runner.missing, "watchdog did not retry the pending firewall with unchanged ARP")

	writeARP(after)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	runner.onRestore = func(context.Context) { cancel() }
	logs.Reset()
	d.watch(ctx)
	runner.onRestore = nil
	require.Same(t, context.Canceled, ctx.Err(), "fixture did not cancel an in-flight restore")
	require.Equal(t, applies+4, runner.applyCalls, "fixture did not cancel an in-flight restore")
	require.NotContains(t, logs.String(), "msg=\"rule update\"", "canceled restore was reported as a firewall error")

	// A new ARP change while installation is pending must still use the
	// verified repair path, not an ordinary install that skips its audit.
	writeARP(before)
	d.watch(t.Context())
	entries := d.Journal(journal.Audit).Find(journal.Query{Filters: map[string]string{"target": "firewall"}}, nil).Entries
	require.Equal(t, applies+5, runner.applyCalls, "ARP change bypassed pending firewall recovery")
	require.False(t, runner.missing, "ARP change bypassed pending firewall recovery")
	require.Contains(t, runner.restoreInput, "-s "+before+"/32", "ARP change bypassed pending firewall recovery")
	require.Len(t, entries, 2, "ARP change bypassed pending firewall recovery: %+v", entries)
	require.NotNil(t, entries[0].Firewall, "ARP change bypassed pending firewall recovery: %+v", entries)
	require.Equal(t, "restored", entries[0].Firewall.Outcome, "ARP change bypassed pending firewall recovery: %+v", entries)
}

func TestWatchdogRejectsUnsafeNeighborUpdate(t *testing.T) {
	for _, failure := range []string{"changed NDMS overlay", "partial publication"} {
		t.Run(failure, func(t *testing.T) {
			ndms := failure == "changed NDMS overlay"
			d, runner, writeARP := watchdogAddressFixture(t, ndms)
			if ndms {
				// Only the projection changes; an address comparison alone
				// must not skip the core and firewall reconciliation.
				d.readNDMS = func(context.Context) (ndmsSnapshot, string) { return watchdogNDMSSnapshot(""), "" }
			} else {
				blockRuleSetDestination(t, filepath.Join(d.opt.RuleSetDir, "clients-split.json"))
				writeARP(watchdogMovedIP)
			}
			generation, applies := d.eng.Generation(), runner.applyCalls
			d.watch(t.Context())
			require.True(t, runner.missing, "unsafe update was not detached with the old core retained")
			require.Equal(t, applies, runner.applyCalls, "unsafe update was not detached with the old core retained")
			require.True(t, d.eng.Generation() == generation, "unsafe update was not detached with the old core retained")
			if ndms {
				got := d.NDMSPolicy()
				require.Equal(t, "stale", got.State, "watchdog promoted the rejected NDMS projection: %+v", got)
				require.Equal(t, ndmsRead, got.Reason, "watchdog promoted the rejected NDMS projection: %+v", got)
				rows := d.Devices()
				require.Len(t, rows, 1, "device view lost the accepted NDMS policy: %+v", rows)
				require.Equal(t, model.ModeSplit, rows[0].Mode, "device view lost the accepted NDMS policy: %+v", rows)
				require.Equal(t, "ndms", rows[0].RoutingSource, "device view lost the accepted NDMS policy: %+v", rows)
			}
			// A firewall-only notification cannot publish rejected dependencies.
			d.checkFirewallEvent(t.Context(), "netfilter_hook")
			require.True(t, runner.missing, "firewall-only event reopened interception after %s", failure)
			require.Equal(t, applies, runner.applyCalls, "firewall-only event reopened interception after %s", failure)
		})
	}
}

// watchdogStageDaemon keeps stage tests on private artifacts and a fake firewall,
// without relying on a running core or bound DNS/TCP listeners.
func watchdogStageDaemon(t *testing.T) (*Daemon, *watchdogRunner) {
	t.Helper()
	d, runner := eventDaemon(t, time.Hour)
	runner.missing, runner.applyDelay = false, 0
	d.cfg.LAN.Interface = "lan0"
	d.cfg.Intercept.Mode = model.InterceptRedirect
	d.cfg.Clients = []model.Client{{MAC: watchdogMAC, Mode: model.ModeSplit}}
	d.topology.Ingress.Interfaces = []string{"lan0"}
	d.neighbors = watchdogStageNeighbors(watchdogOriginalIP)
	return d, runner
}

func watchdogStageNeighbors(ip string) devices.Neighbors {
	return devices.Neighbors{Unique: map[string]devices.ARPBinding{
		watchdogMAC: {IP: netip.MustParseAddr(ip), Interface: "lan0"},
	}}
}

func TestWatchdogNeighborCoreStageRejectsUnsafeCandidate(t *testing.T) {
	for _, stage := range []string{"publication", "FakeIP", "inline"} {
		t.Run(stage, func(t *testing.T) {
			d, runner := watchdogStageDaemon(t)
			switch stage {
			case "FakeIP":
				d.cfg.Intercept.Mode = model.InterceptTProxy
				d.cfg.Groups = []model.Group{{Name: "Synthetic", Target: model.TargetDirect, FakeIP: true, Entries: []string{"fakeip.test"}}}
			case "inline":
				d.cfg.Clients[0].DirectSourceIPv4 = "192.0.2.78"
			}
			accepted, err := d.compileLocked(nil)
			require.NoError(t, err)
			d.plan = accepted.Plan
			previous := d.neighbors
			d.neighbors = watchdogStageNeighbors(watchdogMovedIP)
			candidate, err := d.compileConfigLocked(d.cfg, d.topology, ndmsRouting{})
			require.NoError(t, err)
			require.Nil(t, candidate.Plan.OpenWrtScope, "unexpected dependency types")
			require.Equal(t, stage == "FakeIP", candidate.Plan.FakeIP, "unexpected dependency types")
			require.Equal(t, stage == "inline", candidate.InlineClientRules, "unexpected dependency types")
			if stage == "publication" {
				blockRuleSetDestination(t, filepath.Join(d.opt.RuleSetDir, "clients-split.json"))
			}
			// Inject rejection at engine construction even if publication is
			// mistakenly bypassed. No candidate can start a listener.
			candidate.SingBox = []byte(`{"outbounds":[{"type":"invalid-test-outbound"}]}`)
			d.mu.Lock()
			proceed := d.applyWatchdogNeighborCoreLocked(t.Context(), candidate, previous, false)
			d.mu.Unlock()
			require.False(t, proceed, "unsafe %s candidate escaped dependency retry", stage)
			require.True(t, d.dependenciesPending, "unsafe %s candidate escaped dependency retry", stage)
			rows := d.Devices()
			require.Len(t, rows, 1, "unsafe candidate replaced the accepted neighbor view: %+v", rows)
			require.Equal(t, watchdogOriginalIP, rows[0].IP, "unsafe candidate replaced the accepted neighbor view: %+v", rows)
			require.Equal(t, 0, runner.applyCalls, "wrong interception outcome after %s rejection", stage)
			require.Equal(t, stage != "inline", runner.missing, "wrong interception outcome after %s rejection", stage)
		})
	}
}

func TestWatchdogCompileRejectionSchedulesNeighborRetry(t *testing.T) {
	for _, tc := range []struct {
		name        string
		err         error
		wantRestore bool
	}{
		{name: "invalid candidate", err: errors.New("synthetic compile failure")},
		{name: "rule budget", err: compile.ErrIngressRuleBudget, wantRestore: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, runner := watchdogStageDaemon(t)
			d.plan = netfilter.Plan{Mode: model.InterceptRedirect, Interfaces: []string{"lan0"}, TCPPort: 15080}
			runner.missing = true
			d.mu.Lock()
			d.rejectWatchdogNeighborCompileLocked(t.Context(), tc.err)
			d.mu.Unlock()
			require.True(t, d.neighborUpdatePending, "compile rejection did not schedule an ARP retry")
			if tc.wantRestore {
				require.Equal(t, 1, runner.applyCalls, "budget rejection did not repair the unchanged accepted plan")
				require.False(t, runner.missing, "budget rejection did not repair the unchanged accepted plan")
				require.Equal(t, d.plan.Render(), runner.restoreInput, "budget rejection did not repair the unchanged accepted plan")
			} else {
				require.Equal(t, 0, runner.applyCalls, "ordinary compile rejection unexpectedly restored interception")
				require.True(t, runner.missing, "ordinary compile rejection unexpectedly restored interception")
			}
		})
	}
}

func TestWatchdogNDMSInstallStageRetainsAcceptedPlanOnFailure(t *testing.T) {
	d, runner := watchdogStageDaemon(t)
	d.cfg.NDMSPolicy = "selected"
	d.cfg.Clients[0].Mode = model.ModeInherit
	d.cfg.Networks = []model.Network{{CIDR: "192.0.2.0/24", Mode: model.ModeSplit}}
	d.ndms.observe(watchdogNDMSSnapshot("selected"), "")
	d.ndms.accepted, _ = d.ndms.candidate(d.cfg)
	accepted, err := d.compileLocked(nil)
	require.NoError(t, err)
	d.plan = accepted.Plan
	previous := d.neighbors
	d.neighbors = watchdogStageNeighbors(watchdogMovedIP)
	d.ndms.observe(watchdogNDMSSnapshot(""), "")
	routing, changed := d.ndms.candidate(d.cfg)
	require.True(t, changed, "fixture did not withdraw the selected device")
	candidate, err := d.compileConfigLocked(d.cfg, d.topology, routing)
	require.NoError(t, err)
	require.NoError(t, d.publishCompiledLocked(candidate))
	runner.applyErr = errors.New("synthetic NDMS firewall install failure")
	d.mu.Lock()
	d.commitWatchdogNeighborPlanLocked(t.Context(), candidate.Plan, previous, routing, true, true)
	d.mu.Unlock()
	require.Equal(t, 1, runner.applyCalls, "rejected overlay was not attempted then detached")
	require.True(t, runner.missing, "rejected overlay was not attempted then detached")
	require.Contains(t, runner.restoreInput, "-s "+watchdogMovedIP+"/32 -j RETURN", "rejected overlay was not attempted then detached")
	require.Equal(t, accepted.Plan.Render(), d.plan.Render(), "failed install did not restore the accepted plan for retry")
	require.True(t, d.planPending, "failed install did not restore the accepted plan for retry")
	require.True(t, d.dependenciesPending, "failed install did not restore the accepted plan for retry")
	rows := d.Devices()
	require.Len(t, rows, 1, "failed install promoted the rejected neighbor or NDMS policy: %+v", rows)
	require.Equal(t, watchdogOriginalIP, rows[0].IP, "failed install promoted the rejected neighbor or NDMS policy: %+v", rows)
	require.Equal(t, "ndms", rows[0].RoutingSource, "failed install promoted the rejected neighbor or NDMS policy: %+v", rows)
	require.Equal(t, model.ModeSplit, rows[0].Mode, "failed install promoted the rejected neighbor or NDMS policy: %+v", rows)
}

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
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/route/rule"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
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
			if d.restored != tc.wantCount {
				t.Fatalf("restorations = %d, want %d", d.restored, tc.wantCount)
			}
			if tc.sticky && runner.applyCalls != 2 {
				t.Fatalf("persistent verification failure should attempt exactly two repairs, got %d", runner.applyCalls)
			}
			if tc.wantOutcome == "apply_failed" || tc.wantOutcome == "verify_failed" {
				if !strings.Contains(logs.String(), "rule restoration failed") || !strings.Contains(logs.String(), "trigger=watchdog") {
					t.Fatalf("missing system error: %s", logs.String())
				}
			} else if logs.Len() != 0 {
				t.Fatalf("routine repair duplicated into system log: %s", logs.String())
			}
			entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
			if tc.wantOutcome == "" {
				if len(entries) != 0 {
					t.Fatalf("healthy firewall produced audit entries: %+v", entries)
				}
				return
			}
			if len(entries) != 1 {
				t.Fatalf("audit entries = %+v", entries)
			}
			raw, err := json.Marshal(entries[0])
			if err != nil {
				t.Fatal(err)
			}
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
			if err := json.Unmarshal(raw, &event); err != nil {
				t.Fatal(err)
			}
			if event.Firewall == nil {
				t.Fatalf("missing firewall evidence: %s", raw)
			}
			f := event.Firewall
			if f.Trigger != "watchdog" || f.DurationMS == nil || *f.DurationMS < 0 {
				t.Fatalf("recovery source or duration missing: %s", raw)
			}
			if f.Outcome != tc.wantOutcome || f.Before == nil {
				t.Fatalf("unexpected evidence: %s", raw)
			}
			b := f.Before
			if b.Table != "nat" || b.Chain != "PREROUTING" || b.Target != "KEENPROXY_TCP" || b.ExitCode != -1 || !strings.Contains(b.Error, "synthetic check failure") {
				t.Fatalf("check failure context lost: %s", raw)
			}
			if (f.After != nil) != tc.sticky || (f.ApplyError != "") != (tc.applyErr != nil) {
				t.Fatalf("incorrect recovery evidence: %s", raw)
			}
			if !strings.Contains(entries[0].Details, "KEENPROXY_TCP") || !strings.Contains(entries[0].Details, "synthetic check failure") {
				t.Fatalf("missing readable details: %+v", entries[0])
			}
			if tc.applyErr != nil && !strings.Contains(entries[0].Details, tc.applyErr.Error()) {
				t.Fatalf("Apply failure missing from readable audit details: %+v", entries[0])
			}
			if tc.wantCount == 1 && entries[0].Action != "Interception rules restored" {
				t.Fatalf("unexpected success action: %+v", entries[0])
			}
			if tc.wantCount == 0 && entries[0].Action != "Interception rules not restored" {
				t.Fatalf("unexpected failure action: %+v", entries[0])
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
				if d.restored != 0 || len(entries) != 0 || logs.Len() != 0 {
					t.Fatalf("shutdown recorded recovery: count=%d entries=%+v logs=%s", d.restored, entries, logs.String())
				}
				if runner.restores != wantRestores || (phase == "before check" && runner.calls != 0) {
					t.Fatalf("commands after shutdown: calls=%d restores=%d, want restores=%d", runner.calls, runner.restores, wantRestores)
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
			if d.restored != 0 || !runner.missing || len(d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries) != 0 {
				t.Fatal("watchdog modified intentionally stopped interception")
			}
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
			if err := d.Apply(ctx, cfg); err != nil {
				t.Fatalf("initial apply: %v", err)
			}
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
					if err != nil || r.Rcode != code || len(r.Answer) != 0 {
						t.Errorf("%s DNS: wanted %s, got %v (%v)", network, dns.RcodeToString[code], r, err)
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
			if !errors.Is(err, runner.applyErr) {
				t.Fatalf("failed apply returned %v", err)
			}
			var rollbackErr *ApplyRollbackError
			if !errors.As(err, &rollbackErr) {
				t.Errorf("Apply did not report the failed rollback: %v", err)
			}
			entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
			latest := entries[0]
			diag := latest.FirewallApply
			if diag == nil || diag.Restore == nil || diag.RollbackRestore == nil ||
				diag.Restore.Line != 4 || diag.Restore.Table != "nat" || diag.Restore.Chain != netfilter.ChainDNS ||
				diag.RollbackRestore.Line != 4 {
				t.Fatalf("apply and rollback diagnostics were not retained: %+v", latest)
			}
			if runner.applyCalls != 3 || d.planOn || d.Config().LAN.Interface != cfg.LAN.Interface {
				t.Fatalf("expected failed rollback to leave the previous plan pending: calls=%d on=%v", runner.applyCalls, d.planOn)
			}
			if d.dns != listening {
				t.Fatal("changing DNS interception exceptions restarted the DNS listener")
			}
			assertDNS(dns.RcodeServerFailure)
			runner.applyErr = nil
			if trigger == "watchdog" {
				// Neighbor discovery must continue even while the previous plan is pending.
				d.neighbors = devices.Neighbors{Unique: map[string]devices.ARPBinding{"00:11:22:33:44:55": {IP: netip.MustParseAddr("192.0.2.10")}}}
				d.watch(ctx)
				if len(d.neighbors.Unique) != 0 {
					t.Fatal("watchdog left stale neighbors")
				}
			} else {
				// Residual jumps do not prove the pending rules were installed.
				runner.missing = false
				d.checkFirewallEvent(ctx, trigger)
			}
			if !d.Status(ctx).Firewall || d.restored != 1 || runner.applyCalls != 4 {
				t.Fatalf("previous plan did not recover: on=%v restorations=%d applies=%d", d.planOn, d.restored, runner.applyCalls)
			}
			if !strings.Contains(runner.restoreInput, "-s 192.0.2.53/32") || strings.Contains(runner.restoreInput, "-s 192.0.2.54/32") {
				t.Fatalf("recovered firewall did not use previous DNS bypass sources:\n%s", runner.restoreInput)
			}
			assertDNS(dns.RcodeNameError)
			d.shutdown()
			stopped = true
			if !runner.missing {
				t.Fatal("shutdown left the recovered interception rules installed")
			}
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
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatalf("initial apply: %v", err)
	}

	next := d.Config()
	next.DNS.BypassSources = []string{"192.0.2.54"}
	runner.applyErr = &exec.ExitError{Stderr: []byte("iptables-restore: line 4 failed\n")}
	runner.applyErrAt = runner.applyCalls + 1
	err := d.Apply(ctx, next)
	var rollbackErr *ApplyRollbackError
	if !errors.Is(err, runner.applyErr) || errors.As(err, &rollbackErr) {
		t.Fatalf("Apply should report only the draft restore failure, got %v", err)
	}
	if runner.applyCalls != runner.applyErrAt+1 || !d.Status(ctx).Firewall ||
		!strings.Contains(runner.restoreInput, "-s 192.0.2.53/32") || strings.Contains(runner.restoreInput, "-s 192.0.2.54/32") {
		t.Fatalf("previous firewall not restored: applies=%d, rules:\n%s", runner.applyCalls, runner.restoreInput)
	}
	entries := d.Journal(journal.Audit).Find(journal.Query{Text: "Configuration apply failed"}, nil).Entries
	if len(entries) != 1 {
		t.Fatalf("expected one failed apply audit entry, got %+v", entries)
	}
	diag := entries[0].FirewallApply
	if diag == nil || diag.Restore == nil || diag.Restore.Line != 4 || diag.RollbackRestore != nil {
		t.Fatalf("audit should retain only the draft restore failure on line 4: %+v", diag)
	}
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
			if err := d.Apply(ctx, cfg); err != nil {
				t.Fatal(err)
			}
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
			if !errors.Is(err, draftFailure) || !errors.As(err, &rollback) {
				t.Fatalf("Apply returned %v, want the draft failure with a failed rollback", err)
			}
			if !runner.missing || rollback.detachFailed {
				t.Fatalf("expected the TCP jump to be absent without a spurious detach failure: absent=%t, error=%v", runner.missing, err)
			}
			if got := d.Config(); got.DNS.Listen != cfg.DNS.Listen || len(got.DNS.BypassSources) != 0 {
				t.Fatalf("failed rollback retained draft DNS configuration: %+v", got.DNS)
			}
		})
	}
}

// occupyApplyDNSPort reserves UDP after probing TCP to avoid the active redirect range.
func occupyApplyDNSPort(t *testing.T) string {
	t.Helper()
	udp, tcp := listenDNSPair(t)
	t.Cleanup(func() { _ = udp.Close() })
	if err := tcp.Close(); err != nil {
		t.Fatal(err)
	}
	return udp.LocalAddr().String()
}

func TestApplyAuditsRollbackRestoreAfterDraftDNSFailure(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	cfg := quietConfig(t)
	runner := &watchdogRunner{missing: true}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}

	draft := d.Config()
	draft.DNS.Listen = occupyApplyDNSPort(t)
	runner.applyErrAt = runner.applyCalls + 1
	runner.applyErr = &exec.ExitError{Stderr: []byte("iptables-restore: line 4 failed\n")}
	var rollback *ApplyRollbackError
	if err := d.Apply(ctx, draft); !errors.Is(err, syscall.EADDRINUSE) || !errors.As(err, &rollback) {
		t.Fatalf("Apply returned %v, want the draft DNS bind failure with a failed rollback", err)
	}
	entries := d.Journal(journal.Audit).Find(journal.Query{Text: "Configuration apply failed"}, nil).Entries
	if len(entries) != 1 {
		t.Fatalf("expected one failed apply audit entry, got %+v", entries)
	}
	diag := entries[0].FirewallApply
	if diag == nil || diag.Restore != nil || diag.RollbackRestore == nil ||
		diag.RollbackRestore.Line != 4 || diag.RollbackRestore.Table != "nat" || diag.RollbackRestore.Chain != netfilter.ChainDNS {
		t.Fatalf("audit lost rollback-only restore failure: %+v", diag)
	}
}

func TestCanceledApplyRestoresPreviousFirewall(t *testing.T) {
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	path := writeSavedConfig(t, cfg)
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	runner := &watchdogRunner{missing: true}
	d := newMemoryDaemon(t, path, runner)
	d.runCtx = t.Context()
	t.Cleanup(d.shutdown)
	d.mu.Lock()
	blocked, err := d.startLocked(d.runCtx, d.applyLocked)
	d.mu.Unlock()
	if err != nil || blocked != nil {
		t.Fatalf("startup: blocked=%t, err=%v", blocked != nil, err)
	}
	oldPlan := runner.restoreInput

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	runner.onRestore = func(ctx context.Context) {
		switch runner.applyCalls {
		case 2:
			if runner.restoreInput == oldPlan {
				t.Error("draft did not change the firewall plan")
			}
			cancel()
		case 3:
			if _, ok := ctx.Deadline(); !ok {
				t.Error("firewall rollback has no deadline")
			}
		}
	}
	next := d.Config()
	next.LAN.Interface = "lan-test"
	if err := d.Apply(ctx, next); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled apply returned %v", err)
	}
	if runner.applyCalls != 3 || runner.restoreInput != oldPlan || d.planPending || !d.Status(d.runCtx).Firewall {
		t.Fatalf("previous firewall not restored before Apply returned: applies=%d pending=%t missing=%t", runner.applyCalls, d.planPending, runner.missing)
	}
	if got := d.Config().LAN.Interface; got != cfg.LAN.Interface {
		t.Fatalf("active LAN = %q, want %q", got, cfg.LAN.Interface)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, saved) {
		t.Fatalf("canceled apply changed saved configuration: %v", err)
	}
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
		if err := os.WriteFile(d.opt.ARPPath, []byte(arp), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(phase, want string) {
		t.Helper()
		binding := d.neighbors.Unique[mac]
		if got := binding.IP.String(); got != want || len(d.neighbors.Unique) != 1 {
			t.Fatalf("%s: neighbors = %+v, want %s at %s", phase, d.neighbors, mac, want)
		}
		rules, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, "clients-split.json"))
		if err != nil {
			t.Fatal(err)
		}
		for _, ip := range []string{oldIP, staleIP, newIP, movedIP} {
			inRules := bytes.Contains(rules, []byte(ip+"/32"))
			inFirewall := strings.Contains(runner.restoreInput, "-s "+ip+"/32")
			if inRules != (ip == want) || inFirewall != (ip == want) {
				t.Fatalf("%s: ip %s: in rules=%t, in firewall=%t, want %t", phase, ip, inRules, inFirewall, ip == want)
			}
			for _, iface := range []string{cfg.LAN.Interface, oldLAN, newLAN} {
				match := " -i " + iface + " -s " + ip + "/32 "
				if strings.Contains(runner.restoreInput, match) != (ip == want && iface == binding.Interface) {
					t.Fatalf("%s: unexpected scope for %s on %s:\n%s", phase, ip, iface, runner.restoreInput)
				}
			}
		}
	}
	writeARP(oldIP, newIP)
	d.mu.Lock()
	blocked, err := d.startLocked(ctx, d.applyLocked)
	d.mu.Unlock()
	if err != nil || blocked != nil {
		t.Fatalf("startup: blocked=%t, err=%v", blocked != nil, err)
	}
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
	if err := d.Apply(ctx, next); !errors.Is(err, runner.applyErr) {
		t.Fatalf("failed apply returned %v", err)
	}
	if lan := d.Config().LAN; runner.applyCalls != 3 || len(lan.AdditionalInterfaces) != 1 || lan.AdditionalInterfaces[0] != oldLAN {
		t.Fatalf("old ingress was not rolled back: restore attempts=%d, LAN=%+v", runner.applyCalls, lan)
	}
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
	if err := d.Apply(ctx, next); !errors.Is(err, runner.applyErr) {
		t.Fatalf("apply with incomplete rollback returned %v", err)
	}
	if d.planOn || d.planPending || d.apply.rollbackPending == nil || d.Status(ctx).DNS != "" ||
		d.Config().DNS.FirefoxCanary != cfg.DNS.FirefoxCanary ||
		d.neighbors.Unique[mac].IP.String() != oldIP {
		t.Fatal("incomplete rollback did not retain the previous config and snapshot with interception disabled")
	}
	d.checkFirewallEvent(ctx, "netfilter_hook")
	d.watch(ctx)
	if runner.applyCalls != 4 || d.planOn {
		t.Fatalf("attempted to install a plan before restoring dependencies: restores=%d", runner.applyCalls)
	}
	if err := os.Remove(blockedWrite); err != nil {
		t.Fatal(err)
	}
	d.watch(ctx)
	if runner.applyCalls != 5 || !d.planOn || d.apply.rollbackPending != nil || d.Status(ctx).DNS == "" {
		t.Fatalf("watchdog did not restore the previous plan and DNS: restores=%d", runner.applyCalls)
	}
	check("watchdog rollback", oldIP)

	if err := d.Apply(ctx, next); err != nil {
		t.Fatalf("apply changed ingress: %v", err)
	}
	check("successful apply", newIP)
	if details := lastAudit(t, d, "Apply configuration"); !strings.Contains(details, "LAN interfaces changed") {
		t.Fatalf("ingress change missing from audit: %s", details)
	}

	writeARP(staleIP, movedIP)
	unrelated := d.Config()
	unrelated.DNS.BypassSources = []string{"203.0.113.53"}
	if err := d.Apply(ctx, unrelated); err != nil {
		t.Fatalf("apply unrelated change: %v", err)
	}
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
				if err != nil {
					t.Fatal(err)
				}
			}
			writeARP(tc.beforeARP)
			d.mu.Lock()
			blocked, err := d.startLocked(ctx, d.applyLocked)
			d.mu.Unlock()
			if err != nil || blocked != nil {
				t.Fatalf("startup: blocked=%t, err=%v", blocked != nil, err)
			}
			checkRules := func(phase, ingress string, excluded bool) {
				t.Helper()
				var want []netip.Addr
				if excluded {
					want = []netip.Addr{addr}
				}
				if !slices.Equal(d.plan.Excluded, want) {
					t.Errorf("%s exclusions = %v, want %v", phase, d.plan.Excluded, want)
				}
				redirect := "-A " + netfilter.ChainTCP + " -i " + ingress + " -s " + subnet + " -p tcp -j REDIRECT"
				i, j := strings.Index(runner.restoreInput, bypass), strings.Index(runner.restoreInput, redirect)
				if j < 0 || (i >= 0) != excluded || i > j {
					t.Errorf("%s: wrong client exception or subnet redirect (want exception=%t):\n%s", phase, excluded, runner.restoreInput)
				}
			}
			checkRules("startup", lan, tc.beforeMode == model.ModeOff)
			if tc.beforeARP == known && d.clientName(addr) != label {
				t.Fatal("startup did not publish the observed client name")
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
					if err != nil {
						t.Fatal(err)
					}
					return raw
				}
				saved, restores := readSaved(), runner.applyCalls
				var localLog bytes.Buffer
				d.log = slog.New(slog.NewTextHandler(&localLog, nil))
				err := d.Apply(ctx, next)
				if got := d.Config(); got.Revision != before.Revision || got.LAN.Interface != lan ||
					!slices.Equal(got.Clients, before.Clients) || runner.applyCalls != restores ||
					!bytes.Equal(readSaved(), saved) {
					t.Error("rejected Apply changed the active or saved configuration or installed firewall rules")
				}
				checkRules("rejected Apply", lan, false)
				if err == nil || !strings.Contains(err.Error(), "ARP") || !strings.Contains(err.Error(), "retry") ||
					strings.Contains(err.Error(), d.opt.ARPPath) {
					t.Fatalf("want actionable ARP rejection without path, got %v", err)
				}
				if details := lastAudit(t, d, "Configuration rejected"); details != err.Error() {
					t.Errorf("ARP rejection audit = %q, want %q", details, err)
				}
				if log := localLog.String(); !strings.Contains(log, "err=") || strings.Contains(log, d.opt.ARPPath) {
					t.Errorf("expected a local ARP failure cause without path, got %q", log)
				}
				if got := d.clientName(addr); got != "" {
					t.Errorf("journal retained unverified ownership: %q", got)
				}
				writeARP(strings.ReplaceAll(known, "* "+lan+"\n", "* "+next.LAN.Interface+"\n"))
				if err := d.Apply(ctx, next); err != nil {
					t.Fatalf("Apply retry with fresh ARP: %v", err)
				}
				if got := d.Config(); got.Revision == before.Revision || bytes.Equal(readSaved(), saved) {
					t.Error("successful retry did not publish and persist the draft")
				}
				checkRules("retry", next.LAN.Interface, true)
				return
			}
			if err := d.Apply(ctx, next); err != nil {
				t.Fatal(err)
			}
			checkRules("immediate Apply", lan, tc.wantExcluded)
			if got := d.clientName(addr); got != tc.wantName {
				t.Errorf("client journal name = %q, want %q", got, tc.wantName)
			}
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
		if err := os.WriteFile(d.opt.ARPPath, []byte(header+strings.Join(rows, "")+peer), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	source := func(ip, device string) netfilter.IngressSource {
		return netfilter.IngressSource{IP: netip.MustParseAddr(ip), Interface: device}
	}
	check := func(phase, global string, scoped ...netfilter.IngressSource) {
		t.Helper()
		var wantGlobal []netip.Addr
		if global != "" {
			wantGlobal = []netip.Addr{netip.MustParseAddr(global)}
			if !strings.Contains(runner.restoreInput, "-A "+netfilter.ChainTCP+" -s "+global+"/32 -j RETURN") {
				t.Fatalf("%s: expected global bypass for %s:\n%s", phase, global, runner.restoreInput)
			}
		}
		if !slices.Equal(d.plan.Excluded, wantGlobal) || !slices.Equal(d.plan.ExcludedIngress, scoped) {
			t.Fatalf("%s: exclusions = %v, %v; want %v, %v", phase, d.plan.Excluded, d.plan.ExcludedIngress, wantGlobal, scoped)
		}
		for _, e := range scoped {
			rule := "-A " + netfilter.ChainTCP + " -i " + e.Interface + " -s " + e.IP.String() + "/32 -j RETURN"
			if !strings.Contains(runner.restoreInput, rule) {
				t.Fatalf("%s: expected scoped bypass for %v:\n%s", phase, e, runner.restoreInput)
			}
		}
	}
	home, guest := row(homeIP, "lan0"), row(guestIP, "lan1")
	wan := row("192.0.2.200", "wan0") // Same MAC inside a participating source subnet, but not on an ingress interface.
	writeARP(home, guest, wan)
	d.mu.Lock()
	blocked, err := d.startLocked(ctx, d.applyLocked)
	d.mu.Unlock()
	if err != nil || blocked != nil {
		t.Fatalf("startup: blocked=%t, err=%v", blocked != nil, err)
	}
	check("startup", homeIP)

	next := d.Config()
	next.LAN.AdditionalInterfaces = []string{"lan1"}
	if err := d.Apply(ctx, next); err != nil {
		t.Fatal(err)
	}
	check("apply", "", source(homeIP, "lan0"), source(guestIP, "lan1"))
	devicesByMAC := map[string]Device{}
	for _, device := range d.Devices() {
		devicesByMAC[device.MAC] = device
	}
	ambiguous, ok := devicesByMAC[mac]
	if !ok || !ambiguous.BindingUnresolved || ambiguous.IP != "" {
		t.Fatalf("ambiguous MAC not reported without a chosen address: %+v", devicesByMAC)
	}
	if _, ok := devicesByMAC[peerMAC]; !ok {
		t.Fatalf("resolved peer missing: %+v", devicesByMAC)
	}
	applies := runner.applyCalls
	writeARP(wan, guest, home)
	d.watch(ctx)
	if runner.applyCalls != applies {
		t.Fatal("reordered ARP rows reinstalled unchanged rules")
	}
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
	if err := d.Apply(ctx, next); !errors.Is(err, runner.applyErr) {
		t.Fatalf("failed apply returned %v", err)
	}
	if d.apply.rollbackPending == nil || d.planOn {
		t.Fatal("failed rollback did not leave interception disabled pending repair")
	}
	if err := os.Remove(blockedWrite); err != nil {
		t.Fatal(err)
	}
	d.watch(ctx)
	if d.apply.rollbackPending != nil || !d.planOn {
		t.Fatal("watchdog did not complete rollback")
	}
	check("watchdog rollback", "", source(homeIP, "lan0"), source(movedIP, "lan1"))

	// When the second binding expires, the remaining address still belongs
	// to different clients on lan0 and lan1. The exception must stay scoped.
	writeARP(home, wan)
	d.watch(ctx)
	check("watchdog resolved MAC", "", source(homeIP, "lan0"))
	guestRule := "-A " + netfilter.ChainTCP + " -i lan1 -s " + homeIP + "/32"
	if !strings.Contains(runner.restoreInput, guestRule+" -p tcp -j REDIRECT") ||
		strings.Contains(runner.restoreInput, guestRule+" -j RETURN") {
		t.Fatalf("resolving the MAC disabled interception for another ingress:\n%s", runner.restoreInput)
	}
	offRules, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, "clients-off.json"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(offRules, []byte(homeIP+"/32")) {
		t.Fatalf("resolving the MAC put another client in the global Off class:\n%s", offRules)
	}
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
	if err != nil || blocked != nil {
		t.Fatalf("startup: blocked=%t, err=%v", blocked != nil, err)
	}
	bound, err := netip.ParseAddrPort(d.Status(ctx).DNS)
	if err != nil || bound.Port() == 0 {
		t.Fatalf("invalid DNS listener address: %v (%v)", bound, err)
	}
	checkPort := func(phase string, attempts int) {
		t.Helper()
		if runner.applyCalls != attempts {
			t.Fatalf("%s: %d restores, want %d", phase, runner.applyCalls, attempts)
		}
		for _, proto := range []string{"udp", "tcp"} {
			rule := fmt.Sprintf("-A %s -i %s -p %s -m %s --dport 53 -j REDIRECT --to-ports %d\n",
				netfilter.ChainDNS, cfg.LAN.Interface, proto, proto, bound.Port())
			if !strings.Contains(runner.restoreInput, rule) {
				t.Fatalf("%s: missing DNS redirect %q in:\n%s", phase, rule, runner.restoreInput)
			}
		}
	}
	checkPort("startup", 1)

	next := d.Config()
	next.DNS.BypassSources = []string{"192.0.2.53"}
	if err := d.Apply(ctx, next); err != nil {
		t.Fatal(err)
	}
	checkPort("apply", 2)

	const ip = "192.0.2.10"
	arp := fmt.Sprintf("IP address HW type Flags HW address Mask Device\n%s 0x1 0x2 %s * %s\n", ip, mac, cfg.LAN.Interface)
	if err := os.WriteFile(d.opt.ARPPath, []byte(arp), 0o600); err != nil {
		t.Fatal(err)
	}
	d.watch(ctx)
	checkPort("watchdog", 3)
	if !strings.Contains(runner.restoreInput, "-s "+ip+"/32") {
		t.Fatalf("watchdog did not rebuild the plan with the discovered client:\n%s", runner.restoreInput)
	}
}

func TestFirewallRecoveryRetriesWhenRulesDisappearDuringVerification(t *testing.T) {
	d, runner := eventDaemon(t, time.Hour)
	runner.dropAfterInsert = true
	var logs bytes.Buffer
	d.log = slog.New(slog.NewTextHandler(&logs, nil))
	d.checkFirewallEvent(context.Background(), "netfilter_hook")

	entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
	if runner.applyCalls != 2 || len(entries) != 1 || entries[0].Action != "Interception rules restored" || logs.Len() != 0 {
		t.Fatalf("transient rebuild reported failure: applies=%d audit=%+v logs=%s", runner.applyCalls, entries, logs.String())
	}
}

func TestFirewallRecoveryDoesNotRetryUnrelatedInsertFailure(t *testing.T) {
	d, runner := eventDaemon(t, time.Hour)
	runner.insertErr = &exec.Error{Name: "iptables", Err: exec.ErrNotFound}
	d.checkFirewallEvent(t.Context(), "netfilter_hook")

	entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
	if len(entries) != 1 || entries[0].Firewall == nil {
		t.Fatalf("missing recovery evidence: %+v", entries)
	}
	event := entries[0].Firewall
	if runner.applyCalls != 1 || event.Outcome != "apply_failed" || event.Insert == nil ||
		event.Insert.Reason != "execution_failed" || event.Insert.Target != netfilter.ChainTCP || event.After != nil {
		t.Fatalf("unrelated jump insertion failure should be reported without reinstalling: restores=%d, event=%+v", runner.applyCalls, event)
	}
}

func TestFirewallRetryApplyFailureHasNoStaleVerification(t *testing.T) {
	d, runner := eventDaemon(t, time.Hour)
	runner.dropAfterInsert = true
	runner.applyErrAt = 2
	runner.applyErr = errors.New("synthetic retry contention")
	d.checkFirewallEvent(context.Background(), "netfilter_hook")

	entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
	if len(entries) != 1 || entries[0].Firewall == nil {
		t.Fatalf("missing recovery evidence: %+v", entries)
	}
	event := entries[0].Firewall
	if event.Outcome != "apply_failed" || event.ApplyError != runner.applyErr.Error() || event.After != nil || d.restored != 0 {
		t.Fatalf("retry mixed evidence from different attempts: %+v", event)
	}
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
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.shutdown)

	// Address discovery changes the plan, but old entry jumps remain healthy.
	d.neighbors = devices.Neighbors{Unique: map[string]devices.ARPBinding{"00:11:22:33:44:55": {IP: netip.MustParseAddr("192.0.2.10")}}}
	runner.applyErr = errors.New("synthetic update contention")
	d.watch(ctx)
	if runner.applyCalls != 2 || runner.missing {
		t.Fatalf("failed update must leave old entry jumps present: %+v", runner)
	}
	runner.applyErr = nil
	d.watch(ctx)
	entries := d.Journal(journal.Audit).Find(journal.Query{Filters: map[string]string{"target": "firewall"}}, nil).Entries
	if runner.applyCalls != 3 || len(entries) != 1 || entries[0].Firewall == nil || entries[0].Firewall.Outcome != "restored" {
		t.Fatalf("unchanged neighbors prevented retry: applies=%d events=%+v", runner.applyCalls, entries)
	}
}

func TestWatchdogRetriesClientRuleSetWrite(t *testing.T) {
	ctx := context.Background()
	d, runner := eventDaemon(t, time.Hour)
	t.Cleanup(d.shutdown)
	d.opt.RuleSetDir = t.TempDir()
	d.cfg.LAN.Interface = "lan0"
	d.cfg.Intercept.TCPPort = freeRedirectTCPPort(t)
	d.cfg.Clients = []model.Client{{MAC: "02:00:00:00:00:01", Mode: model.ModeSplit}}
	if _, err := d.compileLocked(nil); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(d.opt.RuleSetDir, "clients-split.json")
	// A directory at the destination prevents the atomic publication.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	const ip = "192.0.2.10"
	arp := "IP address HW type Flags HW address Mask Device\n" + ip + " 0x1 0x2 02:00:00:00:00:01 * lan0\n"
	if err := os.WriteFile(d.opt.ARPPath, []byte(arp), 0600); err != nil {
		t.Fatal(err)
	}
	runner.missing = false
	d.watch(ctx)
	if runner.applyCalls != 0 {
		t.Fatal("installed firewall before writing client rule-set")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	d.watch(ctx)
	data, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(data, []byte(ip+"/32")) {
		t.Fatalf("client rule-set did not converge after write failure: %s (%v)", data, err)
	}
	if runner.applyCalls != 1 || !strings.Contains(runner.restoreInput, ip) {
		t.Fatalf("firewall did not install the new client address: %+v", runner)
	}
	d.watch(ctx)
	if runner.applyCalls != 1 {
		t.Fatal("reapplied firewall for unchanged neighbors")
	}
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
		if err := os.WriteFile(d.opt.ARPPath, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	route := func(ip string) string { return watchdogTCPRoute(t, d, ip) }
	setARP(learned)
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	revision := d.Config().Revision
	bound := route(learned)
	if !d.apply.activeRouteMetadata.Load().directLeaves[bound] || route(pin) != "direct" {
		t.Fatalf("precondition: learned client must use bound Direct and pinned client must use system, learned route: %q", bound)
	}
	refresh := func(ip string) {
		t.Helper()
		old := d.eng.Generation()
		setARP(ip)
		d.watch(t.Context())
		if d.eng.Generation() == old || d.neighbors.Unique[mac].IP.String() != ip || d.dependenciesPending ||
			!d.planOn || runner.missing || !strings.Contains(runner.restoreInput, "-s "+pin+"/32 -p tcp -j REDIRECT") ||
			d.Config().Revision != revision {
			t.Fatalf("watchdog did not accept the neighbor update for %s while keeping the pinned IPv4 intercepted", ip)
		}
	}
	refresh(pin)
	if got := route(pin); got != "reject" {
		t.Errorf("conflicting IPv4 selected %q on the running core, want reject", got)
	}
	refresh(learned)
	if got := route(pin); got != "direct" || route(learned) != bound {
		t.Fatalf("normal routing did not return after conflict cleared: pinned=%q, learned=%q", got, route(learned))
	}
}

// watchdogTCPRoute inspects the route the running core selects for a public destination.
func watchdogTCPRoute(t *testing.T, d *Daemon, ip string) string {
	t.Helper()
	_, ctx, ok := d.eng.Outbound("direct")
	if !ok {
		t.Fatal("no running core")
	}
	router := service.FromContext[adapter.Router](ctx)
	if router == nil {
		t.Fatal("no router on the running core")
	}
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
		if err := os.WriteFile(d.opt.ARPPath, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	setARP("198.51.100.33")
	d.planOn = false
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	watched := filepath.Join(d.opt.RuleSetDir, "clients-split.json")
	before, err := os.ReadFile(watched)
	if err != nil || !bytes.Contains(before, []byte("198.51.100.33/32")) {
		t.Fatalf("ordinary watched class = %s (%v)", before, err)
	}
	old := d.eng.Generation()
	setARP("198.51.100.34")
	d.neighborUpdatePending = true // make Apply rescan before constructing the inline candidate
	draft := *cfg
	draft.Clients = slices.Clone(cfg.Clients)
	draft.Clients[0].DirectSourceIPv4 = source
	if err := d.Apply(t.Context(), &draft); err != nil {
		t.Fatal(err)
	}
	if after, err := os.ReadFile(watched); err != nil || !bytes.Equal(before, after) {
		t.Fatalf("enabling binding rewrote the previous generation's watched class: %s (%v)", after, err)
	}
	if d.eng.Generation() == old {
		t.Fatal("enabling source binding did not replace the ordinary core")
	}

	old = d.eng.Generation()
	setARP("198.51.100.35")
	runner.onRestore = func(context.Context) {
		if d.eng.Generation() == old {
			t.Error("watchdog started installing the new firewall plan on the old bound core")
		}
	}
	d.watch(t.Context())
	runner.onRestore = nil
	if d.eng.Generation() == old || !strings.Contains(runner.restoreInput, "198.51.100.35/32") {
		t.Fatal("ARP membership did not swap the bound core before accepting the new source plan")
	}
	old = d.eng.Generation()
	reason = ""
	snapshot = ndmsSnapshot{policies: []NDMSPolicy{{ID: "limited"}}, hosts: map[string]string{mac: "limited"}}
	d.watch(t.Context())
	if d.eng.Generation() == old || d.ndms.accepted.members[mac] != "limited" {
		t.Fatal("NDMS membership did not swap the bound core before accepting the new overlay")
	}

	// Force the candidate to fail opening its listener after the old
	// generation has closed. The new ARP address must not be installed.
	conflict, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conflict.Close()
	port := d.cfg.Intercept.TCPPort
	d.cfg.Intercept.TCPPort = uint16(conflict.Addr().(*net.TCPAddr).Port)
	setARP("198.51.100.36")
	previous := runner.applyCalls
	for range 2 { // normal update and topology retry
		d.watch(t.Context())
		if _, _, running := d.eng.Outbound("direct"); running {
			t.Fatal("listener conflict unexpectedly left a running core")
		}
		if d.neighbors.Unique[mac].IP.String() != "198.51.100.35" || runner.applyCalls != previous ||
			d.plan.TCPPort != port || !d.dependenciesPending || !d.planOn || runner.missing ||
			!d.eng.SourceQuarantined(netip.MustParseAddr("198.51.100.35")) {
			t.Fatalf("failed bound update advanced plan or stopped interception: neighbor=%v, plan port=%d, applies=%d, pending=%v, on=%v, missing=%v",
				d.neighbors.Unique[mac], d.plan.TCPPort, runner.applyCalls, d.dependenciesPending, d.planOn, runner.missing)
		}
	}
	d.cfg.Intercept.TCPPort = port
	runner.onRestore = func(context.Context) {
		if !d.eng.SourceQuarantined(netip.MustParseAddr("198.51.100.35")) {
			t.Error("membership quarantine ended before the recovered plan was installed")
		}
	}
	d.watch(t.Context())
	runner.onRestore = nil
	if d.dependenciesPending || d.neighbors.Unique[mac].IP.String() != "198.51.100.36" ||
		!strings.Contains(runner.restoreInput, "198.51.100.36/32") || d.eng.SourceQuarantined(netip.MustParseAddr("198.51.100.35")) {
		t.Fatal("bound update did not recover and install the new source after the port conflict cleared")
	}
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
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	old := d.eng.Generation()
	applies := runner.applyCalls
	if !d.apply.activeRouteMetadata.Load().directLeaves[watchdogTCPRoute(t, d, ownerIP)] {
		t.Fatal("precondition: accepted NDMS policy must bind the owner")
	}
	if pending {
		raw := d.cfg.Connections[0].Outbound
		raw["type"] = "invalid-test-outbound"
		arp := "IP address HW type Flags HW address Mask Device\n198.51.100.41 0x1 0x2 02:00:00:00:00:03 * lan0\n"
		if err := os.WriteFile(d.opt.ARPPath, []byte(arp), 0600); err != nil {
			t.Fatal(err)
		}
		d.watch(t.Context())
		if !d.dependenciesPending || d.eng.Generation() != old || d.eng.SourceQuarantined(netip.MustParseAddr(ownerIP)) ||
			runner.applyCalls != applies || runner.missing {
			t.Fatal("precondition: unrelated address update must leave only dependency retry pending")
		}
	}
	// The invalid binding is dormant in the accepted overlay. Only the
	// latest overlay activates it, thus only that core fails construction.
	d.cfg.Clients[1].DirectSourceIPv4 = "invalid-test-address"
	snapshot.hosts = map[string]string{other: "limited"}
	d.watch(t.Context())
	if !d.eng.SourceQuarantined(netip.MustParseAddr(ownerIP)) || d.ndms.accepted.members[owner] != "limited" {
		t.Fatal("failed replacement did not fence the polled withdrawal without accepting it")
	}
	reason = ndmsRead // subsequent polls are unavailable, not a return to the accepted policy
	d.watch(t.Context())
	reason = ""
	snapshot = ndmsSnapshot{policies: []NDMSPolicy{{ID: "different"}}, hosts: map[string]string{owner: "different"}}
	d.watch(t.Context())
	if d.eng.Generation() != old || !d.eng.SourceQuarantined(netip.MustParseAddr(ownerIP)) ||
		d.eng.SourceQuarantined(netip.MustParseAddr(otherIP)) || !d.dependenciesPending ||
		d.ndms.accepted.members[owner] != "limited" || runner.applyCalls != applies || runner.missing {
		t.Fatal("retry reopened the stale binding rather than retaining the active core and quarantine")
	}
	d.cfg.Clients[1].DirectSourceIPv4 = source
	d.cfg.Connections[0].Outbound["type"] = "socks"
	runner.onRestore = func(context.Context) {
		if d.ndms.accepted.members[owner] != "limited" || !d.eng.SourceQuarantined(netip.MustParseAddr(ownerIP)) {
			t.Error("NDMS withdrawal promoted or quarantine removed before firewall installation")
		}
	}
	if pending {
		runner.applyErr = errors.New("synthetic NDMS firewall restore failure")
		d.watch(t.Context())
		applies++
		if d.ndms.accepted.members[owner] != "limited" || !d.eng.SourceQuarantined(netip.MustParseAddr(ownerIP)) {
			t.Fatal("failed firewall installation accepted the overlay or reopened the retired address")
		}
		runner.applyErr = nil
	}
	d.watch(t.Context())
	runner.onRestore = nil
	if d.eng.Generation() == old || d.eng.SourceQuarantined(netip.MustParseAddr(ownerIP)) || d.dependenciesPending ||
		d.ndms.accepted.members[other] != "limited" || d.ndms.accepted.members[owner] != "" ||
		runner.applyCalls != applies+1 || runner.missing {
		t.Fatal("recovery did not install the most recent complete NDMS overlay")
	}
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
	if err != nil {
		t.Fatal(err)
	}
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
		if err := os.WriteFile(d.opt.ARPPath, []byte(base), 0600); err != nil {
			t.Fatal(err)
		}
	}
	setARP(oldIP, false)
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	if systemOverride && (watchdogTCPRoute(t, d, oldIP) != "direct" ||
		!d.apply.activeRouteMetadata.Load().directLeaves[watchdogTCPRoute(t, d, newIP)]) {
		t.Fatal("precondition: source override must suppress the bound subnet at the old address only")
	}
	original, applies := d.eng.Generation(), runner.applyCalls
	accepted := d.plan.Render()
	assertRejected := func(wantFence bool) {
		t.Helper()
		d.watch(t.Context())
		if d.eng.Generation() != original || !d.neighborUpdatePending || !d.planOn || runner.missing ||
			runner.applyCalls != applies || d.plan.Render() != accepted ||
			d.eng.SourceQuarantined(netip.MustParseAddr(oldIP)) != wantFence ||
			d.eng.SourceQuarantined(netip.MustParseAddr(stableIP)) {
			t.Fatalf("budget rejection did not keep accepted interception and the expected targeted quarantine (fenced=%v)", wantFence)
		}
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
	if d.eng.Generation() == original || d.eng.SourceQuarantined(netip.MustParseAddr(oldIP)) ||
		!correctRoute || d.dependenciesPending || runner.missing || runner.applyCalls != applies+1 {
		t.Fatal("repair did not install the new ownership and clear its quarantine")
	}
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
				if err := os.WriteFile(d.opt.ARPPath, []byte(raw), 0600); err != nil {
					t.Fatal(err)
				}
			}
			setARP(acceptedIP, otherIP)
			if err := d.Apply(t.Context(), cfg); err != nil {
				t.Fatal(err)
			}
			oldRoute := watchdogTCPRoute(t, d, acceptedIP)
			bound := oldRoute
			if tc.systemOverride {
				bound = watchdogTCPRoute(t, d, reassigned)
				if oldRoute != "direct" {
					t.Fatal("precondition: explicit system override must suppress the subnet binding")
				}
			}
			if !d.apply.activeRouteMetadata.Load().directLeaves[bound] || watchdogTCPRoute(t, d, otherIP) != "direct" {
				t.Fatalf("precondition: bound and ordinary clients did not have distinct routes, bound=%q", bound)
			}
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
				if !strings.Contains(logs.String(), "sing-box configuration:") ||
					!strings.Contains(logs.String(), "invalid-test-outbound") {
					t.Fatalf("candidate did not fail before the core swap: %s", logs.String())
				}
				if !d.dependenciesPending || d.neighbors.Unique[owner].IP.String() != acceptedIP ||
					!d.planOn || runner.missing || runner.applyCalls != applies {
					t.Fatalf("failed update did not keep accepted interception pending retry: applied=%d pending=%v on=%v missing=%v",
						runner.applyCalls, d.dependenciesPending, d.planOn, runner.missing)
				}
			}
			if tc.pending {
				setARP(acceptedIP, nextOtherIP)
				assertFailedUpdate()
				if d.eng.Generation() != old || watchdogTCPRoute(t, d, acceptedIP) != oldRoute ||
					d.eng.SourceQuarantined(netip.MustParseAddr(acceptedIP)) || d.eng.SourceQuarantined(netip.MustParseAddr(otherIP)) {
					t.Fatal("an unrelated failed address update disrupted the bound client")
				}
			}
			setARP(reassigned, acceptedIP)
			for range 2 {
				assertFailedUpdate()
				if d.eng.Generation() != old || !d.eng.SourceQuarantined(netip.MustParseAddr(acceptedIP)) ||
					d.eng.SourceQuarantined(netip.MustParseAddr(reassigned)) || d.eng.SourceQuarantined(netip.MustParseAddr(otherIP)) {
					t.Fatal("failed replacement did not quarantine only the reassigned address on the running core")
				}
			}
			runner.missing = true
			d.checkFirewallEvent(t.Context(), "netfilter_hook")
			if runner.missing || runner.applyCalls != applies+1 ||
				strings.Contains(runner.restoreInput, reassigned+"/32") || d.eng.Generation() != old ||
				!d.eng.SourceQuarantined(netip.MustParseAddr(acceptedIP)) {
				t.Fatal("firewall reload did not repair the accepted plan while retaining the source fence")
			}
			applies++
			raw["type"] = "socks"
			d.watch(t.Context())
			if d.dependenciesPending || d.eng.SourceQuarantined(netip.MustParseAddr(acceptedIP)) ||
				!d.planOn || runner.missing || runner.applyCalls != applies+1 ||
				d.neighbors.Unique[owner].IP.String() != reassigned || d.neighbors.Unique[other].IP.String() != acceptedIP {
				t.Fatal("retry did not recover and install the new ownership")
			}
			wantAtOld, wantAtNew := "direct", bound
			if tc.systemOverride {
				wantAtOld, wantAtNew = bound, "direct"
			}
			if gotOld, gotNew := watchdogTCPRoute(t, d, acceptedIP), watchdogTCPRoute(t, d, reassigned); gotOld != wantAtOld || gotNew != wantAtNew {
				t.Fatalf("source routes after recovery = %q, %q; want %q, %q", gotOld, gotNew, wantAtOld, wantAtNew)
			}
		})
	}
}

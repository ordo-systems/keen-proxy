package daemon

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
)

func TestScopedDNSDomainSelection(t *testing.T) {
	domains := scopedDomains(&model.Group{
		Entries:         []string{"work.example", "retired.example", "10.77.0.80/32"},
		DisabledEntries: []string{"retired.example"},
	})
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"WORK.example.", true},
		{"vpn.work.example.", true},
		{`vpn\.work.example.`, false},
		{"notwork.example.", false},
		{"retired.example.", false},
		{"10.77.0.80.", false},
	} {
		if got := matchesScopedDomain(domains, tc.name); got != tc.want {
			t.Errorf("match %q = %t, want %t", tc.name, got, tc.want)
		}
	}
}

type scopeProbeRunner struct {
	err      error
	block    bool
	commands [][]string
}

func (r *scopeProbeRunner) Run(ctx context.Context, _ string, name string, args ...string) error {
	r.commands = append(r.commands, append([]string{name}, args...))
	if r.block {
		<-ctx.Done()
		return ctx.Err()
	}
	return r.err
}

func scopeProbeDaemon(t *testing.T, runner *scopeProbeRunner) *Daemon {
	t.Helper()
	return New(Options{RuleSetDir: t.TempDir(), Firewall: &netfilter.Firewall{Run: runner}})
}

func TestOpenWrtScopeAvailableProbe(t *testing.T) {
	t.Run("reads fw4 without the daemon lock", func(t *testing.T) {
		runner := &scopeProbeRunner{}
		d := scopeProbeDaemon(t, runner)
		d.mu.Lock()
		result := make(chan bool, 1)
		go func() {
			available, _ := d.OpenWrtScopeCapability(context.Background())
			result <- available
		}()
		var got bool
		select {
		case got = <-result:
		case <-time.After(time.Second):
			d.mu.Unlock()
			t.Fatal("probe waits for the daemon lock")
		}
		d.mu.Unlock()
		if !got {
			t.Fatal("read-only fw4 probe failed")
		}
		want := []string{"nft", "list", "table", "inet", "fw4"}
		if len(runner.commands) != 1 || !slices.Equal(runner.commands[0], want) {
			t.Fatalf("probe commands = %v, want %v", runner.commands, want)
		}
	})
	t.Run("command failure", func(t *testing.T) {
		d := scopeProbeDaemon(t, &scopeProbeRunner{err: errors.New("nft is unavailable")})
		if available, retryable := d.OpenWrtScopeCapability(t.Context()); available || retryable {
			t.Fatal("failed probe reported availability")
		}
	})
	t.Run("request deadline bounds the probe", func(t *testing.T) {
		d := scopeProbeDaemon(t, &scopeProbeRunner{block: true})
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		defer cancel()
		started := time.Now()
		d.opt.NativeOpenWrt = true
		if available, retryable := d.OpenWrtScopeCapability(ctx); available || !retryable {
			t.Fatal("canceled native probe must report a retryable failure")
		}
		if elapsed := time.Since(started); elapsed > time.Second {
			t.Fatalf("probe ignored its deadline: %v", elapsed)
		}
	})
	t.Run("missing firewall", func(t *testing.T) {
		if available, retryable := New(Options{RuleSetDir: t.TempDir()}).OpenWrtScopeCapability(t.Context()); available || retryable {
			t.Fatal("probe without a firewall reported availability")
		}
	})
}

func scopeStateFixtures() (*model.Config, *netfilter.OpenWrtScopePlan) {
	scope := &model.OpenWrtScope{
		Ingress: "br-lan.10", Group: "work", DNSListen: "192.168.7.5:15354",
		DNSUpstream: "udp://10.77.0.53", TCPPort: 18082, ReplyMark: 12,
	}
	return &model.Config{OpenWrtScope: scope}, &netfilter.OpenWrtScopePlan{
		Ingress: scope.Ingress, DNSListen: netip.MustParseAddrPort(scope.DNSListen),
		TCPPort: scope.TCPPort, ReplyMark: scope.ReplyMark,
	}
}

func scopeStateDaemon(cfg *model.Config, plan *netfilter.OpenWrtScopePlan) *Daemon {
	d := &Daemon{cfg: cfg, interceptionRuntime: interceptionRuntime{plan: netfilter.Plan{OpenWrtScope: plan}}}
	d.dns, d.dnsScoped, d.dnsScopeResolver = new(dnsfront.Server), new(dnsfront.Server), new(dnsfront.Server)
	d.dnsPolicy = cfg
	return d
}

func TestOpenWrtScopeState(t *testing.T) {
	cfg, plan := scopeStateFixtures()
	t.Run("absent without configured scope", func(t *testing.T) {
		empty := &model.Config{}
		if got := scopeStateDaemon(empty, nil).openWrtScopeStateLocked(empty, true); got != "" {
			t.Fatalf("state = %q, want empty", got)
		}
	})
	t.Run("configured without matching plan", func(t *testing.T) {
		d := scopeStateDaemon(cfg, nil)
		if got := d.openWrtScopeStateLocked(cfg, true); got != openWrtScopeUnavailable {
			t.Fatalf("state = %q, want unavailable", got)
		}
		mismatched := *plan
		mismatched.DNSListen = netip.MustParseAddrPort("192.168.7.6:15354")
		d.plan.OpenWrtScope = &mismatched
		if got := d.openWrtScopeStateLocked(cfg, true); got != openWrtScopeUnavailable {
			t.Fatalf("mismatched plan state = %q, want unavailable", got)
		}
	})
	t.Run("firewall and listeners required", func(t *testing.T) {
		if got := scopeStateDaemon(cfg, plan).openWrtScopeStateLocked(cfg, false); got != openWrtScopeUnavailable {
			t.Fatalf("unhealthy firewall state = %q, want unavailable", got)
		}
		d := scopeStateDaemon(cfg, plan)
		d.dnsScoped = nil
		if got := d.openWrtScopeStateLocked(cfg, true); got != openWrtScopeUnavailable {
			t.Fatalf("missing scoped listener state = %q, want unavailable", got)
		}
		d = scopeStateDaemon(cfg, plan)
		d.dnsPolicy = &model.Config{OpenWrtScope: &model.OpenWrtScope{ReplyMark: 13}}
		if got := d.openWrtScopeStateLocked(cfg, true); got != openWrtScopeUnavailable {
			t.Fatalf("stale listener policy state = %q, want unavailable", got)
		}
	})
	t.Run("active", func(t *testing.T) {
		if got := scopeStateDaemon(cfg, plan).openWrtScopeStateLocked(cfg, true); got != openWrtScopeActive {
			t.Fatalf("state = %q, want active", got)
		}
	})
	t.Run("guarded", func(t *testing.T) {
		d := scopeStateDaemon(cfg, plan)
		d.plan.ScopeGuardOnly = true
		d.dns, d.dnsScoped, d.dnsScopeResolver, d.dnsPolicy = nil, nil, nil, nil
		if got := d.openWrtScopeStateLocked(cfg, true); got != openWrtScopeGuarded {
			t.Fatalf("state = %q, want guarded", got)
		}
		if got := d.openWrtScopeStateLocked(cfg, false); got != openWrtScopeUnavailable {
			t.Fatalf("unhealthy guarded state = %q, want unavailable", got)
		}
	})
	t.Run("pending rollback", func(t *testing.T) {
		d := scopeStateDaemon(cfg, plan)
		d.apply.rollbackPending = &model.Config{}
		if got := d.openWrtScopeStateLocked(cfg, true); got != openWrtScopeUnavailable {
			t.Fatalf("rollback state = %q, want unavailable", got)
		}
	})
}

func TestStatusOpenWrtScopeUsesRollbackSnapshot(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	d.cfg = &model.Config{}
	if got := d.Status(t.Context()).OpenWrtScope; got != "" {
		t.Fatalf("state without configured scope = %q, want empty", got)
	}
	cfg, _ := scopeStateFixtures()
	d.cfg = cfg
	d.planOn = false
	if got := d.Status(t.Context()).OpenWrtScope; got != openWrtScopeUnavailable {
		t.Fatalf("configured but inactive state = %q, want unavailable", got)
	}
	d.apply.rollbackPending = &model.Config{}
	if got := d.Status(t.Context()).OpenWrtScope; got != "" {
		t.Fatalf("rollback snapshot state = %q, want empty", got)
	}
}

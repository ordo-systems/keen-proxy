package daemon

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
		assert.Equal(t, tc.want, matchesScopedDomain(domains, tc.name), "match %q", tc.name)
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
			require.FailNow(t, "probe waits for the daemon lock")
		}
		d.mu.Unlock()
		require.True(t, got, "read-only fw4 probe failed")
		want := []string{"nft", "list", "table", "inet", "fw4"}
		require.Equal(t, [][]string{want}, runner.commands, "probe commands")
	})
	t.Run("command failure", func(t *testing.T) {
		d := scopeProbeDaemon(t, &scopeProbeRunner{err: errors.New("nft is unavailable")})
		available, retryable := d.OpenWrtScopeCapability(t.Context())
		require.False(t, available, "failed probe reported availability")
		require.False(t, retryable, "failed probe reported retryability")
	})
	t.Run("request deadline bounds the probe", func(t *testing.T) {
		d := scopeProbeDaemon(t, &scopeProbeRunner{block: true})
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		defer cancel()
		started := time.Now()
		d.opt.NativeOpenWrt = true
		available, retryable := d.OpenWrtScopeCapability(ctx)
		require.False(t, available, "canceled native probe must not report availability")
		require.True(t, retryable, "canceled native probe must report a retryable failure")
		require.LessOrEqual(t, time.Since(started), time.Second, "probe ignored its deadline")
	})
	t.Run("missing firewall", func(t *testing.T) {
		available, retryable := New(Options{RuleSetDir: t.TempDir()}).OpenWrtScopeCapability(t.Context())
		require.False(t, available, "probe without a firewall reported availability")
		require.False(t, retryable, "probe without a firewall reported retryability")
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
		require.Empty(t, scopeStateDaemon(empty, nil).openWrtScopeStateLocked(empty, true), "state")
	})
	t.Run("configured without matching plan", func(t *testing.T) {
		d := scopeStateDaemon(cfg, nil)
		require.Equal(t, openWrtScopeUnavailable, d.openWrtScopeStateLocked(cfg, true), "state")
		mismatched := *plan
		mismatched.DNSListen = netip.MustParseAddrPort("192.168.7.6:15354")
		d.plan.OpenWrtScope = &mismatched
		require.Equal(t, openWrtScopeUnavailable, d.openWrtScopeStateLocked(cfg, true), "mismatched plan state")
	})
	t.Run("firewall and listeners required", func(t *testing.T) {
		require.Equal(t, openWrtScopeUnavailable, scopeStateDaemon(cfg, plan).openWrtScopeStateLocked(cfg, false), "unhealthy firewall state")
		d := scopeStateDaemon(cfg, plan)
		d.dnsScoped = nil
		require.Equal(t, openWrtScopeUnavailable, d.openWrtScopeStateLocked(cfg, true), "missing scoped listener state")
		d = scopeStateDaemon(cfg, plan)
		d.dnsPolicy = &model.Config{OpenWrtScope: &model.OpenWrtScope{ReplyMark: 13}}
		require.Equal(t, openWrtScopeUnavailable, d.openWrtScopeStateLocked(cfg, true), "stale listener policy state")
	})
	t.Run("active", func(t *testing.T) {
		require.Equal(t, openWrtScopeActive, scopeStateDaemon(cfg, plan).openWrtScopeStateLocked(cfg, true), "state")
	})
	t.Run("guarded", func(t *testing.T) {
		d := scopeStateDaemon(cfg, plan)
		d.plan.ScopeGuardOnly = true
		d.dns, d.dnsScoped, d.dnsScopeResolver, d.dnsPolicy = nil, nil, nil, nil
		require.Equal(t, openWrtScopeGuarded, d.openWrtScopeStateLocked(cfg, true), "state")
		require.Equal(t, openWrtScopeUnavailable, d.openWrtScopeStateLocked(cfg, false), "unhealthy guarded state")
	})
	t.Run("pending rollback", func(t *testing.T) {
		d := scopeStateDaemon(cfg, plan)
		d.apply.rollbackPending = &model.Config{}
		require.Equal(t, openWrtScopeUnavailable, d.openWrtScopeStateLocked(cfg, true), "rollback state")
	})
}

func TestStatusOpenWrtScopeUsesRollbackSnapshot(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	d.cfg = &model.Config{}
	require.Empty(t, d.Status(t.Context()).OpenWrtScope, "state without configured scope")
	cfg, _ := scopeStateFixtures()
	d.cfg = cfg
	d.planOn = false
	require.Equal(t, openWrtScopeUnavailable, d.Status(t.Context()).OpenWrtScope, "configured but inactive state")
	d.apply.rollbackPending = &model.Config{}
	require.Empty(t, d.Status(t.Context()).OpenWrtScope, "rollback snapshot state")
}

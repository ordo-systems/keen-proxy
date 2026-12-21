package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

func TestOpenWrtScopeProjectionPrecedence(t *testing.T) {
	d, _ := scopeProjectionFixtures()
	d.plan.ScopeGuardOnly = true
	d.apply.rollbackPending = &model.Config{}
	for _, cfg := range []*model.Config{nil, {}} {
		assert.Empty(t, projectScopeUnderLock(d, cfg, false), "no scope in the supplied snapshot")
	}

	for _, tc := range []struct {
		name         string
		firewallDown bool
		change       func(*Daemon, *model.Config)
		want         string
	}{
		{"rollback outranks guard", false, func(d *Daemon, _ *model.Config) {
			d.plan.ScopeGuardOnly = true
			d.apply.rollbackPending = &model.Config{}
		}, "unavailable"},
		{"unhealthy firewall outranks guard", true, func(d *Daemon, _ *model.Config) {
			d.plan.ScopeGuardOnly = true
		}, "unavailable"},
		{"missing plan outranks guard", false, func(d *Daemon, _ *model.Config) {
			d.plan.ScopeGuardOnly, d.plan.OpenWrtScope = true, nil
		}, "unavailable"},
		{"malformed listener cannot match even a zero plan address", false, func(d *Daemon, c *model.Config) {
			d.plan.ScopeGuardOnly = true
			c.OpenWrtScope.DNSListen = "not-a-listener"
			d.plan.OpenWrtScope.DNSListen = netip.AddrPort{}
		}, "unavailable"},
		{"stale ingress outranks guard", false, func(d *Daemon, _ *model.Config) {
			d.plan.ScopeGuardOnly = true
			d.plan.OpenWrtScope.Ingress = "other0"
		}, "unavailable"},
		{"stale TCP port outranks guard", false, func(d *Daemon, _ *model.Config) {
			d.plan.ScopeGuardOnly = true
			d.plan.OpenWrtScope.TCPPort++
		}, "unavailable"},
		{"stale reply mark outranks guard", false, func(d *Daemon, _ *model.Config) {
			d.plan.ScopeGuardOnly = true
			d.plan.OpenWrtScope.ReplyMark++
		}, "unavailable"},
		{"guard ignores stale scoped DNS policy", false, func(d *Daemon, _ *model.Config) {
			d.plan.ScopeGuardOnly = true
			d.dnsPolicy.OpenWrtScope.DNSUpstream = "udp://192.0.2.54"
		}, "guarded"},
		{"ordinary listener is required", false, func(d *Daemon, _ *model.Config) {
			d.dns = nil
		}, "unavailable"},
		{"scoped resolver is required", false, func(d *Daemon, _ *model.Config) {
			d.dnsScopeResolver = nil
		}, "unavailable"},
		{"a bound DNS policy is required", false, func(d *Daemon, _ *model.Config) {
			d.dnsPolicy = nil
		}, "unavailable"},
		{"bound policy must contain a scope", false, func(d *Daemon, _ *model.Config) {
			d.dnsPolicy.OpenWrtScope = nil
		}, "unavailable"},
		{"same inlet does not hide a stale DNS group", false, func(d *Daemon, _ *model.Config) {
			d.dnsPolicy.OpenWrtScope.Group = "old-group"
		}, "unavailable"},
		{"same inlet does not hide a stale DNS upstream", false, func(d *Daemon, _ *model.Config) {
			d.dnsPolicy.OpenWrtScope.DNSUpstream = "udp://192.0.2.54"
		}, "unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, cfg := scopeProjectionFixtures()
			tc.change(d, cfg)
			require.Equal(t, tc.want, projectScopeUnderLock(d, cfg, !tc.firewallDown), "scope state")
		})
	}
}

func TestOpenWrtScopeProjectionOwnership(t *testing.T) {
	d, applied := scopeProjectionFixtures()
	expected, expectedApplied := scopeProjectionFixtures()
	plan, draft, policy := d.plan.OpenWrtScope, d.cfg, d.dnsPolicy
	listeners := [3]*dnsfront.Server{d.dns, d.dnsScoped, d.dnsScopeResolver}

	// Scope equality is by value against the bound DNS policy, not the
	// unrelated draft, full Config identity, or compiled destination lists.
	assert.Equal(t, "active", projectScopeUnderLock(d, applied, true), "scope state with equivalent bound scope")
	assert.Same(t, plan, d.plan.OpenWrtScope, "scope projection changed the plan pointer")
	assert.Same(t, draft, d.cfg, "scope projection changed the draft pointer")
	assert.Same(t, policy, d.dnsPolicy, "scope projection changed the policy pointer")
	assert.Same(t, listeners[0], d.dns, "scope projection changed the DNS listener pointer")
	assert.Same(t, listeners[1], d.dnsScoped, "scope projection changed the scoped DNS listener pointer")
	assert.Same(t, listeners[2], d.dnsScopeResolver, "scope projection changed the scope resolver pointer")
	assert.Equal(t, expected.plan, d.plan, "scope projection changed the plan")
	assert.Equal(t, expectedApplied, applied, "scope projection changed the applied snapshot")
	assert.Equal(t, expected.cfg, d.cfg, "scope projection changed the draft snapshot")
	assert.Equal(t, expected.dnsPolicy, d.dnsPolicy, "scope projection changed the bound DNS policy")
}

// Keep the plan off and direct sources empty so Status cannot probe the host.
func TestStatusOpenWrtScopeProjectionConcurrent(t *testing.T) {
	withoutScope := &model.Config{Revision: "ordinary"}
	withScope := &model.Config{Revision: "scoped", OpenWrtScope: &model.OpenWrtScope{Ingress: "demo0"}}
	d := &Daemon{cfg: withScope, apply: applyRuntime{rollbackPending: withoutScope}}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	start := make(chan struct{})
	done := make(chan error, 2)

	go func() {
		<-start
		for i := 0; i < 256 && ctx.Err() == nil; i++ {
			d.mu.Lock()
			if i%2 == 0 {
				d.cfg, d.apply.rollbackPending = withoutScope, withScope
			} else {
				d.cfg, d.apply.rollbackPending = withScope, withoutScope
			}
			d.mu.Unlock()
		}
		done <- ctx.Err()
	}()
	go func() {
		<-start
		want := map[string]string{"ordinary": "unavailable", "scoped": ""}
		for i := 0; i < 256 && ctx.Err() == nil; i++ {
			status := d.Status(ctx)
			if state, ok := want[status.ConfigRevision]; !ok || status.OpenWrtScope != state || status.Firewall {
				done <- fmt.Errorf("inconsistent status: revision=%q scope=%q firewall=%t", status.ConfigRevision, status.OpenWrtScope, status.Firewall)
				return
			}
		}
		done <- ctx.Err()
	}()

	close(start)
	for range 2 {
		select {
		case err := <-done:
			assert.NoError(t, err)
		case <-ctx.Done():
			require.FailNow(t, "scope status workers did not finish before the deadline")
		}
	}
}

// These listeners are inert handles; no server or resolver is ever started.
func scopeProjectionFixtures() (*Daemon, *model.Config) {
	makeScope := func() *model.OpenWrtScope {
		return &model.OpenWrtScope{
			Ingress: "demo0", Group: "work", DNSListen: "192.0.2.53:15354",
			DNSUpstream: "udp://192.0.2.55", TCPPort: 18082, ReplyMark: 12,
		}
	}
	d := &Daemon{
		cfg: &model.Config{Revision: "draft", OpenWrtScope: &model.OpenWrtScope{Ingress: "draft0"}},
		interceptionRuntime: interceptionRuntime{
			dnsPolicy: &model.Config{Revision: "bound", OpenWrtScope: makeScope()},
			plan: netfilter.Plan{OpenWrtScope: &netfilter.OpenWrtScopePlan{
				Ingress: "demo0", DNSListen: netip.MustParseAddrPort("192.0.2.53:15354"), TCPPort: 18082, ReplyMark: 12,
				Destinations:    []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
				ExcludedSources: []netip.Prefix{netip.MustParsePrefix("192.0.2.10/32")},
			}},
			dns:              new(dnsfront.Server),
			dnsScoped:        new(dnsfront.Server),
			dnsScopeResolver: new(dnsfront.Server),
		},
	}
	return d, &model.Config{Revision: "applied", OpenWrtScope: makeScope()}
}

func projectScopeUnderLock(d *Daemon, cfg *model.Config, firewallReady bool) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.openWrtScopeStateLocked(cfg, firewallReady)
}

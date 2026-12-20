package daemon

import (
	"context"
	"fmt"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
)

func TestOpenWrtScopeProjectionPrecedence(t *testing.T) {
	d, _ := scopeProjectionFixtures()
	d.plan.ScopeGuardOnly = true
	d.apply.rollbackPending = &model.Config{}
	for _, cfg := range []*model.Config{nil, {}} {
		if got := projectScopeUnderLock(d, cfg, false); got != "" {
			t.Errorf("no scope in the supplied snapshot: state = %q, want empty", got)
		}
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
			if got := projectScopeUnderLock(d, cfg, !tc.firewallDown); got != tc.want {
				t.Fatalf("scope state = %q, want %q", got, tc.want)
			}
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
	if got := projectScopeUnderLock(d, applied, true); got != "active" {
		t.Errorf("scope state = %q, want active with equivalent bound scope", got)
	}
	if d.plan.OpenWrtScope != plan || d.cfg != draft || d.dnsPolicy != policy ||
		listeners != [3]*dnsfront.Server{d.dns, d.dnsScoped, d.dnsScopeResolver} ||
		!reflect.DeepEqual(d.plan, expected.plan) || !reflect.DeepEqual(applied, expectedApplied) ||
		!reflect.DeepEqual(d.cfg, expected.cfg) || !reflect.DeepEqual(d.dnsPolicy, expected.dnsPolicy) {
		t.Error("scope projection changed the plan, listeners, or configuration snapshots")
	}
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
			if err != nil {
				t.Error(err)
			}
		case <-ctx.Done():
			t.Fatal("scope status workers did not finish before the deadline")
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

package daemon

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
)

type scopeRefreshRunnerFunc func(context.Context, string, string, ...string) error

func (f scopeRefreshRunnerFunc) Run(ctx context.Context, input, name string, args ...string) error {
	return f(ctx, input, name, args...)
}

func TestScopeRefreshTransitions(t *testing.T) {
	const (
		keep = compile.ScopeGuardKeepTCP
		drop = compile.ScopeGuardDropTCP

		overlapWarning = "OpenWrt scope overlaps protected destination"
		tcpWarning     = "OpenWrt scoped TCP bind preflight"
		dnsWarning     = "rebind OpenWrt scoped DNS"
		noDNS          = ""
		oldDNS         = "old"
		newDNS         = "new"
	)
	stepErr := errors.New("synthetic scope refresh failure")
	tests := []struct {
		name                             string
		noConfig, noInstalled            bool
		guarded, listening, carrier, wan bool
		overlap, protectedChanged        bool
		bound, previous, next            int
		fail, cancel                     string
		want                             scopeRefresh
		wantErr                          error
		wantCalls, wantDNS, wantWarning  string
	}{
		{name: "disabled configuration", noConfig: true, carrier: true, listening: true, wantDNS: oldDNS},
		{name: "missing installed scope", noInstalled: true, carrier: true, listening: true, wantDNS: oldDNS},
		{name: "steady active", listening: true, bound: 7, previous: 7, next: 7, wantDNS: oldDNS},
		{name: "carrier conflict on same binding", carrier: true, listening: true, bound: 7, previous: 7, next: 7,
			want: scopeRefresh{guard: drop}, wantCalls: "guard"},
		{name: "scope ingress became WAN without listener", wan: true, bound: 7, previous: 7, next: 7,
			want: scopeRefresh{guard: drop}, wantCalls: "guard"},
		{name: "address loss keeps bound TCP", listening: true, bound: 7, previous: 7,
			want: scopeRefresh{guard: keep}, wantCalls: "guard"},
		{name: "address loss without bound TCP", guarded: true, previous: 7,
			want: scopeRefresh{guard: drop}},
		{name: "guarded address loss retires leftover DNS", guarded: true, listening: true, bound: 7, previous: 7,
			want: scopeRefresh{guard: keep}, wantCalls: "guard"},
		{name: "new overlap drops bound TCP", overlap: true, protectedChanged: true, listening: true, bound: 7, previous: 7, next: 7,
			want: scopeRefresh{guard: drop}, wantCalls: "guard", wantWarning: overlapWarning},
		{name: "overlap reported even on carrier conflict", carrier: true, overlap: true, protectedChanged: true, next: 7,
			want: scopeRefresh{guard: drop}, wantCalls: "guard", wantWarning: overlapWarning},
		{name: "unchanged overlap blocks guarded unbound recovery", guarded: true, overlap: true, previous: 7, next: 7,
			want: scopeRefresh{guard: drop}},
		{name: "unchanged overlap not reconsidered for guarded bound recovery", guarded: true, overlap: true, bound: 7, previous: 7, next: 7,
			want: scopeRefresh{dnsReopened: true}, wantCalls: "guard dns", wantDNS: newDNS},
		{name: "changed nonoverlapping prefix does not degrade", protectedChanged: true, listening: true, bound: 7, previous: 7, next: 7, wantDNS: oldDNS},
		{name: "active DNS-only retry retains bound TCP", bound: 7, previous: 7, next: 7,
			want: scopeRefresh{dnsReopened: true}, wantCalls: "guard dns", wantDNS: newDNS},
		{name: "active device change fences before probe", listening: true, bound: 7, previous: 7, next: 8,
			want: scopeRefresh{tcpRebind: true, dnsReopened: true}, wantCalls: "guard probe dns", wantDNS: newDNS},
		{name: "guarded device recovery probes before fencing", guarded: true, listening: true, previous: 7, next: 8,
			want: scopeRefresh{tcpRebind: true, dnsReopened: true}, wantCalls: "probe guard dns", wantDNS: newDNS},
		{name: "failed active fence preserves existing listener", listening: true, bound: 7, previous: 7, next: 8, fail: "guard",
			wantErr: stepErr, wantCalls: "guard", wantDNS: oldDNS},
		{name: "failed degradation fence preserves existing listener", carrier: true, listening: true, bound: 7, previous: 7, next: 7, fail: "guard",
			wantErr: stepErr, wantCalls: "guard", wantDNS: oldDNS},
		{name: "failed guarded fence preserves existing listener after probe", guarded: true, listening: true, previous: 7, next: 8, fail: "guard",
			wantErr: stepErr, wantCalls: "probe guard", wantDNS: oldDNS},
		{name: "active probe failure drops TCP and warns even on same observed index", listening: true, bound: 7, previous: 8, next: 8, fail: "probe",
			want: scopeRefresh{guard: drop}, wantCalls: "guard probe", wantWarning: tcpWarning},
		{name: "guarded retry of known unbound index suppresses probe warning", guarded: true, listening: true, previous: 8, next: 8, fail: "probe",
			want: scopeRefresh{guard: drop}, wantCalls: "probe", wantDNS: oldDNS},
		{name: "guarded probe failure for new index warns", guarded: true, previous: 7, next: 8, fail: "probe",
			want: scopeRefresh{guard: drop}, wantCalls: "probe", wantWarning: tcpWarning},
		{name: "guarded probe failure with old TCP binding warns", guarded: true, bound: 7, previous: 8, next: 8, fail: "probe",
			want: scopeRefresh{guard: drop}, wantCalls: "probe", wantWarning: tcpWarning},
		{name: "active DNS failure still keeps old TCP", listening: true, bound: 7, previous: 8, next: 8, fail: "dns",
			want: scopeRefresh{guard: keep}, wantCalls: "guard probe dns", wantWarning: dnsWarning},
		{name: "guarded same-index DNS failure without bound TCP suppresses warning", guarded: true, previous: 8, next: 8, fail: "dns",
			want: scopeRefresh{guard: drop}, wantCalls: "probe guard dns"},
		{name: "guarded new-index DNS failure warns", guarded: true, previous: 7, next: 8, fail: "dns",
			want: scopeRefresh{guard: drop}, wantCalls: "probe guard dns", wantWarning: dnsWarning},
		{name: "guarded DNS failure on retained binding suppresses warning", guarded: true, bound: 7, previous: 7, next: 7, fail: "dns",
			want: scopeRefresh{guard: keep}, wantCalls: "guard dns"},
		{name: "canceled active path stops at firewall", cancel: "before", listening: true, bound: 7, previous: 7, next: 8,
			wantErr: context.Canceled, wantCalls: "guard", wantDNS: oldDNS},
		{name: "canceled guarded path stops at probe", cancel: "before", guarded: true, listening: true, previous: 8, next: 8,
			want: scopeRefresh{guard: drop}, wantCalls: "probe", wantDNS: oldDNS},
		{name: "cancellation after guarded probe prevents DNS", cancel: "probe", guarded: true, listening: true, previous: 7, next: 8,
			wantErr: context.Canceled, wantCalls: "probe guard", wantDNS: oldDNS},
		{name: "cancellation after active probe does not skip DNS callback", cancel: "probe", listening: true, bound: 7, previous: 7, next: 8,
			want: scopeRefresh{tcpRebind: true, dnsReopened: true}, wantCalls: "guard probe dns", wantDNS: newDNS},
		{name: "canceled steady state has no side effects", cancel: "before", listening: true, bound: 7, previous: 7, next: 7, wantDNS: oldDNS},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tt.cancel == "before" {
				cancel()
			}
			var logs bytes.Buffer
			scope := &netfilter.OpenWrtScopePlan{
				Ingress: "br-work", DNSListen: netip.MustParseAddrPort("192.0.2.5:15354"),
				Destinations:    []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")},
				ExcludedSources: []netip.Prefix{netip.MustParsePrefix("192.0.2.9/32")},
				TCPPort:         15000, ReplyMark: 12,
			}
			d := &Daemon{
				cfg: &model.Config{OpenWrtScope: &model.OpenWrtScope{Ingress: scope.Ingress}},
				interceptionRuntime: interceptionRuntime{
					installedScope:    netfilter.Plan{OpenWrtScope: scope, FWMark: 1},
					plan:              netfilter.Plan{ScopeGuardOnly: tt.guarded},
					topology:          topology.Topology{ScopeIfIndex: tt.previous},
					scopeBoundIfIndex: tt.bound,
				},
				log: slog.New(slog.NewTextHandler(&logs, nil)),
			}
			if tt.noConfig {
				d.cfg.OpenWrtScope = nil
			}
			if tt.noInstalled {
				d.installedScope.OpenWrtScope = nil
			}
			ordinary := dnsfront.New(dnsfront.Config{})
			d.dns = ordinary
			t.Cleanup(func() { _ = ordinary.Close() })
			if tt.listening {
				d.dnsScoped, d.dnsScopeResolver = newScopeRefreshDNS(t), dnsfront.New(dnsfront.Config{})
			}
			defer d.closeScopedDNSLocked()
			oldListener, oldResolver := d.dnsScoped, d.dnsScopeResolver
			previousPlan, installed, previousTopology := d.plan, d.installedScope.OpenWrtScope, d.topology
			wantScope := *scope
			wantScope.Destinations = slices.Clone(scope.Destinations)
			wantScope.ExcludedSources = slices.Clone(scope.ExcludedSources)
			topology := topology.Topology{
				ScopeIfIndex: tt.next, ScopeCarrierConflict: tt.carrier,
			}
			if tt.wan {
				topology.ProtectedInterfaces = map[string]string{"br-work": "provider"}
			}
			if tt.overlap {
				topology.ProtectedPrefixes = []netip.Prefix{netip.MustParsePrefix("10.77.0.8/32")}
			} else if tt.protectedChanged {
				topology.ProtectedPrefixes = []netip.Prefix{netip.MustParsePrefix("10.78.0.8/32")}
			}
			var calls []string
			checkPair := func(listener, resolver *dnsfront.Server) {
				t.Helper()
				if d.dnsScoped != listener || d.dnsScopeResolver != resolver {
					t.Fatalf("scoped DNS/resolver changed at the wrong step (calls: %v)", calls)
				}
			}
			step := func(name string) error {
				calls = append(calls, name)
				if err := ctx.Err(); err != nil {
					return err
				}
				if tt.cancel == name {
					cancel()
				}
				if tt.fail == name {
					return stepErr
				}
				return nil
			}
			d.opt.Firewall = &netfilter.Firewall{Run: scopeRefreshRunnerFunc(func(c context.Context, input, name string, args ...string) error {
				if c != ctx || name != "nft" || !slices.Equal(args, []string{"-f", "-"}) ||
					!strings.Contains(input, "table ip keenproxy_scope {") ||
					!strings.Contains(input, `iifname "br-work"`) || !strings.Contains(input, "10.77.0.0/24") ||
					!strings.Contains(input, " drop") || strings.Contains(input, " tproxy ") || strings.Contains(input, " dnat ") {
					t.Fatalf("expected a drop-only firewall transaction for the installed scope, got %s %v:\n%s", name, args, input)
				}
				checkPair(oldListener, oldResolver)
				return step("guard")
			})}
			probe := func(c context.Context, s *netfilter.OpenWrtScopePlan, ifIndex int) error {
				if c != ctx || s != scope || ifIndex != tt.next {
					t.Fatalf("probe used wrong context, installed scope or target index: %v / %d", s, ifIndex)
				}
				if tt.guarded {
					checkPair(oldListener, oldResolver)
				} else {
					checkPair(nil, nil)
				}
				return step("probe")
			}
			var replacement, replacementResolver *dnsfront.Server
			start := func() error {
				checkPair(nil, nil)
				// This callback has no context argument; cancellation only affects
				// the firewall and probe steps in this fixture.
				calls = append(calls, "dns")
				if tt.fail == "dns" {
					return stepErr
				}
				replacement, replacementResolver = newScopeRefreshDNS(t), dnsfront.New(dnsfront.Config{})
				d.dnsScoped, d.dnsScopeResolver = replacement, replacementResolver
				return nil
			}

			d.mu.Lock()
			defer d.mu.Unlock()
			got, err := d.prepareScopeRefreshLocked(ctx, topology, tt.protectedChanged, probe, start)
			if got != tt.want || !errors.Is(err, tt.wantErr) {
				t.Errorf("refresh = %+v, err = %v; want %+v, %v", got, err, tt.want, tt.wantErr)
			}
			if gotCalls := strings.Join(calls, " "); gotCalls != tt.wantCalls {
				t.Errorf("refresh effects = %q; want %q", gotCalls, tt.wantCalls)
			}
			if d.dns != ordinary || d.scopeBoundIfIndex != tt.bound || d.topology.ScopeIfIndex != previousTopology.ScopeIfIndex ||
				d.plan.ScopeGuardOnly != previousPlan.ScopeGuardOnly {
				t.Error("prepare modified ordinary DNS or committed accepted scope state")
			}
			if got := d.installedScope.OpenWrtScope; got != installed {
				t.Error("prepare replaced the installed OpenWrt scope")
			} else if got != nil && !reflect.DeepEqual(*got, wantScope) {
				t.Errorf("prepare changed installed OpenWrt scope: got %+v; want %+v", *got, wantScope)
			}
			switch tt.wantDNS {
			case oldDNS:
				checkPair(oldListener, oldResolver)
			case newDNS:
				if replacement == nil {
					t.Fatal("replacement DNS never started")
				}
				checkPair(replacement, replacementResolver)
			case noDNS:
				checkPair(nil, nil)
			}
			if oldListener != nil && oldListener != d.dnsScoped {
				// Close joins one shutdown result per started transport. An
				// already stopped miekg/dns server returns *dns.Error; a
				// still-running one shuts down now and contributes no error.
				err := oldListener.Close()
				var stopped int
				if shutdowns, ok := err.(interface{ Unwrap() []error }); ok {
					for _, shutdown := range shutdowns.Unwrap() {
						if _, ok := shutdown.(*dns.Error); !ok {
							t.Fatalf("unexpected retired scoped DNS shutdown error: %v", shutdown)
						}
						stopped++
					}
				}
				if stopped != 2 {
					t.Fatalf("retired scoped DNS still had an active transport: %d of 2 already stopped (repeat close: %v)", stopped, err)
				}
			}
			if tt.wantWarning == "" {
				if logs.Len() != 0 {
					t.Errorf("unexpected refresh warning: %s", &logs)
				}
			} else if strings.Count(logs.String(), "level=WARN") != 1 || !strings.Contains(logs.String(), tt.wantWarning) {
				t.Errorf("warnings = %s; want one %q warning", &logs, tt.wantWarning)
			}
		})
	}
}

func newScopeRefreshDNS(t *testing.T) *dnsfront.Server {
	t.Helper()
	server := dnsfront.New(dnsfront.Config{Listen: "127.0.0.1:0"})
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	return server
}

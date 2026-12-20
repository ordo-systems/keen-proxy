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

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
)

type topologyCoreFirewallFunc func(context.Context, string, string, ...string) error

func (f topologyCoreFirewallFunc) Run(ctx context.Context, input, name string, args ...string) error {
	return f(ctx, input, name, args...)
}

func TestTopologyCoreRecoveryRegression(t *testing.T) {
	const decodeError = "sing-box configuration:"
	const compileError = "openwrt_scope: missing scoped group"
	guardFailure := errors.New("fixture guard transaction failed")
	for _, tt := range []struct {
		name                               string
		noScope, canceled, alreadyGuarded  bool
		reopened, rebind, failGuard        bool
		guard                              compile.ScopeGuard
		boundIndex                         int
		wantErr                            string
		wantGuard, wantClosed, wantWarning bool
	}{
		{name: "unscoped failure stops before recovery", noScope: true, wantErr: decodeError},
		{name: "canceled caller does not attempt recovery", canceled: true, rebind: true, boundIndex: 17, wantErr: decodeError},
		{name: "drop TCP candidate is already final", guard: compile.ScopeGuardDropTCP, wantErr: decodeError},
		{name: "guard error keeps candidate and listeners", failGuard: true, rebind: true, boundIndex: 17, wantErr: "replace OpenWrt scope firewall:", wantGuard: true, wantWarning: true},
		{name: "guard precedes DNS retirement and compile failure", boundIndex: 17, wantErr: compileError, wantGuard: true, wantClosed: true, wantWarning: true},
		{name: "already guarded fallback does not guard again", alreadyGuarded: true, wantErr: compileError, wantClosed: true, wantWarning: true},
		{name: "reopened DNS already has a guard", reopened: true, rebind: true, wantErr: compileError, wantClosed: true, wantWarning: true},
		{name: "keep TCP candidate falls back without a second guard", guard: compile.ScopeGuardKeepTCP, boundIndex: 17, wantErr: compileError, wantClosed: true, wantWarning: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tt.canceled {
				cancel()
			}
			var logs bytes.Buffer
			accepted := netfilter.Plan{FWMark: 0x100, OpenWrtScope: &netfilter.OpenWrtScopePlan{
				Ingress: "fixture-old", DNSListen: netip.MustParseAddrPort("192.0.2.53:15354"),
				Destinations: []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")}, TCPPort: 18082, ReplyMark: 12,
			}}
			ordinary := dnsfront.New(dnsfront.Config{})
			scoped := dnsfront.New(dnsfront.Config{})
			resolver := dnsfront.New(dnsfront.Config{})
			for _, server := range []*dnsfront.Server{ordinary, scoped, resolver} {
				t.Cleanup(func() { _ = server.Close() })
			}
			// The draft bytes cannot pass JSON decoding. The fallback's
			// missing group fails compilation before another core attempt.
			d := &Daemon{
				cfg: &model.Config{OpenWrtScope: &model.OpenWrtScope{Group: "absent"}},
				log: slog.New(slog.NewTextHandler(&logs, nil)),
				interceptionRuntime: interceptionRuntime{
					plan:              netfilter.Plan{ScopeGuardOnly: tt.alreadyGuarded},
					installedScope:    accepted,
					dns:               ordinary,
					dnsScoped:         scoped,
					dnsScopeResolver:  resolver,
					scopeBoundIfIndex: tt.boundIndex,
				},
			}
			generation := d.eng.Generation()
			metadata := &routeMetadata{cfg: d.cfg}
			d.apply.activeRouteMetadata.Store(metadata)
			d.dnsAdmission.Resume()
			guardCalls := 0
			d.opt.Firewall = &netfilter.Firewall{Run: topologyCoreFirewallFunc(func(gotCtx context.Context, input, name string, args ...string) error {
				guardCalls++
				if gotCtx != ctx || name != "nft" || !slices.Equal(args, []string{"-f", "-"}) ||
					!strings.Contains(input, `iifname "fixture-old"`) || !strings.Contains(input, "th dport 53 drop") ||
					strings.Contains(input, " tproxy ") || strings.Contains(input, " dnat ") {
					t.Errorf("guard must fence the accepted scope before fallback, got %s %v:\n%s", name, args, input)
				}
				if d.dnsScoped != scoped || d.dnsScopeResolver != resolver {
					t.Error("guard must run before scoped DNS is retired")
				}
				if d.mu.TryLock() {
					d.mu.Unlock()
					t.Error("guard ran without the daemon lock")
				}
				if tt.failGuard {
					return guardFailure
				}
				return nil
			})}
			candidate := compile.Output{SingBox: []byte("{"), Plan: netfilter.Plan{Interfaces: []string{"fixture-new"}}}
			if !tt.noScope {
				candidate.Plan.OpenWrtScope = &netfilter.OpenWrtScopePlan{Ingress: "fixture-new"}
			}
			d.mu.Lock()
			got, err := d.applyTopologyCoreLocked(ctx, topology.Topology{}, ndmsRouting{}, scopeRefresh{
				guard: tt.guard, dnsReopened: tt.reopened, tcpRebind: tt.rebind,
			}, candidate)
			d.mu.Unlock()
			if err == nil || !strings.HasPrefix(err.Error(), tt.wantErr) || (tt.failGuard && !errors.Is(err, guardFailure)) {
				t.Fatalf("returned error %v, want %q", err, tt.wantErr)
			}
			wantOut := candidate
			if tt.wantClosed {
				wantOut = compile.Output{}
			}
			if !reflect.DeepEqual(got, wantOut) {
				t.Fatalf("returned output %+v, want %+v", got, wantOut)
			}
			if (guardCalls == 1) != tt.wantGuard || guardCalls > 1 {
				t.Errorf("guard calls = %d, want one call=%t", guardCalls, tt.wantGuard)
			}
			if tt.wantClosed {
				if d.dnsScoped != nil || d.dnsScopeResolver != nil {
					t.Error("fallback compiler failure retained scoped DNS")
				}
			} else if d.dnsScoped != scoped || d.dnsScopeResolver != resolver {
				t.Error("early failure retired the previously owned scoped DNS")
			}
			if d.dns != ordinary || d.scopeBoundIfIndex != tt.boundIndex || d.dnsResumeAfterFirewall != tt.rebind ||
				d.eng.Generation() != generation || d.apply.activeRouteMetadata.Load() != metadata ||
				d.plan.ScopeGuardOnly != tt.alreadyGuarded || d.installedScope.OpenWrtScope != accepted.OpenWrtScope {
				t.Error("failed attempt changed accepted core generation, ordinary DNS, binding, or scope ownership")
			}
			if strings.Contains(logs.String(), "scoped core unavailable, restoring ordinary interception") != tt.wantWarning ||
				strings.Contains(logs.String(), "core restarted") {
				t.Errorf("unexpected recovery diagnostic: %s", logs.String())
			}
		})
	}
}

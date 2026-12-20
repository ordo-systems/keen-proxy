package daemon

import (
	"context"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
)

// statusProbe answers only read commands, entirely from synthetic observations.
type statusProbe struct {
	t         *testing.T
	calls     []string
	nft       map[string]string
	legacyErr error
}

func (p *statusProbe) Run(_ context.Context, input, name string, args ...string) error {
	if name != "iptables" || input != "" || !slices.Contains(args, "-C") {
		p.t.Fatalf("unexpected firewall operation: %s %v", name, args)
	}
	p.calls = append(p.calls, "iptables check")
	return p.legacyErr
}

func (p *statusProbe) Capture(_ context.Context, name string, args ...string) ([]byte, error) {
	call := name + " " + strings.Join(args, " ")
	p.calls = append(p.calls, call)
	reply, ok := p.nft[call]
	if !ok {
		p.t.Fatalf("unexpected firewall query: %s", call)
	}
	return []byte(reply), nil
}

func TestFirewallStatusConfigPriority(t *testing.T) {
	const list = "nft list tables"
	initial := &model.Config{Firewall: model.Firewall{Backend: "nftables"}}
	current := &model.Config{}
	rollback := &model.Config{Firewall: model.Firewall{Backend: "nftables"}}
	rollback.Intercept.Mode, rollback.Intercept.FWMark, rollback.Intercept.RouteTable = model.InterceptTProxy, 0x4000, 121
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	probe := &statusProbe{t: t, nft: map[string]string{list: "table inet fw4\n"}}
	d := &Daemon{
		opt:                 Options{Firewall: &netfilter.Firewall{Run: probe}},
		runCtx:              t.Context(),
		apply:               applyRuntime{revisionEpoch: "synthetic"},
		interceptionRuntime: interceptionRuntime{firewallRun: firewallReconciliation{generation: 35, at: at, lastError: "timeout"}},
	}
	d.checkTProxyRoute = func(route netfilter.TProxyRoute) (bool, error) {
		probe.calls = append(probe.calls, "route")
		if route != (netfilter.TProxyRoute{Mark: 0x4000, Table: 121}) {
			t.Errorf("route probe = %+v, want mark 0x4000 and table 121", route)
		}
		return true, nil
	}

	want := FirewallStatus{Backend: "iptables", State: "unknown", Hooks: map[string]bool{}, ProcessRunning: true}
	check := func(wantCalls ...string) FirewallStatus {
		t.Helper()
		probe.calls = nil
		got := d.FirewallStatus(t.Context())
		if !reflect.DeepEqual(got, want) || !slices.Equal(probe.calls, wantCalls) {
			t.Fatalf("status = %+v, want %+v; probes = %v, want %v", got, want, probe.calls, wantCalls)
		}
		return got
	}
	check() // Reconciliation evidence is not published without any configuration.

	d.opt.InitialConfig = initial
	want.Backend, want.TablePresent = "nftables", new(false)
	want.Generation, want.LastReconcile, want.LastError = new("synthetic:fw:z"), &at, new("timeout")
	check(list)

	d.cfg = current
	want.Backend, want.TablePresent = "iptables", nil
	check()

	d.apply.rollbackPending = rollback
	want.Backend, want.TablePresent = "nftables", new(false)
	want.TProxyMark, want.TProxyRoute = new("0x4000"), new(true)
	got := check("route", list)

	// Results outlive the lock and can be altered by callers without corrupting
	// future reports or the reconciliation evidence.
	*got.LastReconcile = time.Time{}
	*got.LastError = "changed"
	*got.Generation = "changed"
	got.Hooks["unrelated"] = true
	check("route", list)
}

func TestFirewallStatusRouteAndStatePrecedence(t *testing.T) {
	failure := errors.New("synthetic private route or firewall error")
	for _, tt := range []struct {
		name               string
		state              string
		route              *bool
		planOn             bool
		missingJump        bool
		stopped, closed    bool
		requestCanceled    bool
		pending, detaching bool
		blocked            bool
	}{
		{name: "verified route", state: "active", route: new(true), planOn: true},
		{name: "missing route", state: "incomplete", route: new(false), planOn: true},
		{name: "unknown route with live rules", state: "unknown", planOn: true},
		{name: "unknown route with missing rules", state: "incomplete", planOn: true, missingJump: true},
		{name: "canceled process with live rules", state: "incomplete", route: new(true), planOn: true, stopped: true},
		{name: "closed process with live rules", state: "incomplete", route: new(true), planOn: true, closed: true},
		{name: "canceled request with live rules", state: "unknown", route: new(true), planOn: true, requestCanceled: true},
		{name: "pending and blocked", state: "incomplete", route: new(true), pending: true, blocked: true},
		{name: "detach still pending after close", state: "incomplete", route: new(true), detaching: true, closed: true},
		{name: "blocked without rules", state: "inactive", route: new(true), blocked: true},
		{name: "closed without rules", state: "inactive", route: new(true), closed: true},
		{name: "no evidence", state: "unknown", route: new(true)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &model.Config{}
			cfg.Intercept.Mode, cfg.Intercept.FWMark, cfg.Intercept.RouteTable = model.InterceptTProxy, 0x2000, 120
			probe := &statusProbe{t: t}
			if tt.missingJump {
				probe.legacyErr = failure
			}
			runCtx, stop := context.WithCancel(t.Context())
			defer stop()
			if tt.stopped {
				stop()
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tt.requestCanceled {
				cancel()
			}
			d := &Daemon{
				opt:    Options{Firewall: &netfilter.Firewall{Run: probe, IPTables: "iptables"}},
				cfg:    cfg,
				runCtx: runCtx,
				closed: tt.closed,
				interceptionRuntime: interceptionRuntime{
					plan:              netfilter.Plan{Mode: model.InterceptTProxy},
					planOn:            tt.planOn,
					planPending:       tt.pending,
					planDetachPending: tt.detaching,
				},
			}
			if tt.blocked {
				d.apply.startupBlocked = make(chan struct{})
			}
			d.checkTProxyRoute = func(route netfilter.TProxyRoute) (bool, error) {
				probe.calls = append(probe.calls, "route")
				if route != (netfilter.TProxyRoute{Mark: 0x2000, Table: 120}) {
					t.Errorf("route probe = %+v, want mark 0x2000 and table 120", route)
				}
				if tt.route == nil {
					return false, failure
				}
				return *tt.route, nil
			}
			got := d.FirewallStatus(ctx)
			want := FirewallStatus{
				Backend: "iptables", State: tt.state, Hooks: map[string]bool{},
				ProcessRunning: !tt.stopped && !tt.closed, TProxyMark: new("0x2000"), TProxyRoute: tt.route,
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("status = %+v, want %+v", got, want)
			}
			wantCalls := []string{"route"}
			if tt.planOn {
				n := 6 // Five common jumps plus UDP TPROXY.
				if tt.missingJump {
					n = 1
				}
				wantCalls = append(wantCalls, slices.Repeat([]string{"iptables check"}, n)...)
			}
			if !slices.Equal(probe.calls, wantCalls) {
				t.Errorf("probes = %v, want %v", probe.calls, wantCalls)
			}
		})
	}
}

func TestFirewallStatusNativeInspectionEvidence(t *testing.T) {
	const (
		list       = "nft list tables"
		owner      = "nft -a list table ip keenproxy"
		inventory  = "nft -j -a list tables"
		hooks      = "nft -j -a -s list table ip keenproxy"
		ownedTable = `{"nftables":[{"table":{"family":"inet","name":"fw4","handle":1}},{"table":{"family":"ip","name":"keenproxy","handle":42,"comment":"keenproxy-managed-v1"}}]}`
		ownedText  = "table ip keenproxy { # handle 42\n\tcomment \"keenproxy-managed-v1\"\n}\n"
	)
	for _, tt := range []struct {
		name, backend string
		mode          model.InterceptMode
		replies       map[string]string
		calls         []string
		state         string
		present       *bool
		activeHooks   map[string]bool
		planOn        bool
	}{
		{name: "previous legacy plan", backend: "iptables", mode: model.InterceptRedirect, planOn: true,
			replies: map[string]string{list: "table ip keenproxy\n", owner: ownedText}, calls: []string{list, owner},
			state: "incomplete", present: new(true)},
		{name: "native plan without mode", backend: "nftables", planOn: true,
			replies: map[string]string{list: "table inet fw4\n"}, calls: []string{list},
			state: "incomplete", present: new(false)},
		{name: "residual table without a plan",
			replies: map[string]string{list: "table ip keenproxy\n", owner: ownedText}, calls: []string{list, owner},
			state: "incomplete", present: new(true)},
		{name: "fallback ownership denied", backend: "iptables", mode: model.InterceptRedirect, planOn: true,
			replies: map[string]string{list: "table ip keenproxy\n", owner: strings.Replace(ownedText, "keenproxy-managed-v1", "other-owner", 1)},
			calls:   []string{list, owner}, state: "unknown"},
		{name: "owned table with broken hook dump", backend: "nftables", mode: model.InterceptRedirect, planOn: true,
			replies: map[string]string{inventory: ownedTable, hooks: "synthetic private nft tool output"},
			calls:   []string{inventory, hooks}, state: "unknown", present: new(true)},
		{name: "observed hook drift", backend: "nftables", mode: model.InterceptRedirect, planOn: true,
			replies: map[string]string{inventory: ownedTable, hooks: strings.Replace(nftLifecycleInstalled, `"port":1053`, `"port":1054`, 1)},
			calls:   []string{inventory, hooks}, state: "incomplete", present: new(true),
			activeHooks: map[string]bool{"dns": false, "tcp_redirect": true, "quic_guard": true}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			probe := &statusProbe{t: t, nft: tt.replies}
			d := &Daemon{
				opt:    Options{Firewall: &netfilter.Firewall{Run: probe}},
				cfg:    &model.Config{Firewall: model.Firewall{Backend: "nftables"}},
				runCtx: t.Context(),
				interceptionRuntime: interceptionRuntime{
					planOn: tt.planOn,
					plan:   netfilter.Plan{Backend: tt.backend, Mode: tt.mode, Interfaces: []string{"br-lan"}, DNSPort: 1053, TCPPort: 19080},
				},
			}
			got := d.FirewallStatus(t.Context())
			if got.Backend != "nftables" || !got.ProcessRunning || got.State != tt.state ||
				!reflect.DeepEqual(got.TablePresent, tt.present) || got.LastError != nil ||
				got.Hooks == nil || !maps.Equal(got.Hooks, tt.activeHooks) {
				t.Errorf("status = %+v, want state %q, present %v, hooks %v, no raw error", got, tt.state, tt.present, tt.activeHooks)
			}
			if !slices.Equal(probe.calls, tt.calls) {
				t.Errorf("probes = %v, want %v", probe.calls, tt.calls)
			}
		})
	}
}

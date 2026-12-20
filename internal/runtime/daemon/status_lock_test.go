package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
)

type blockingHealthRunner struct {
	once    sync.Once
	entered chan struct{}
	release chan struct{}
	err     error
	capture func(context.Context, string, ...string) ([]byte, error)
	calls   int
	mu      sync.Mutex
}

func (r *blockingHealthRunner) Run(ctx context.Context, _, _ string, _ ...string) error {
	r.mu.Lock()
	r.calls++
	r.mu.Unlock()
	if r.entered != nil {
		r.once.Do(func() { close(r.entered) })
	}
	if r.release != nil {
		select {
		case <-r.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return r.err
}

func (r *blockingHealthRunner) Capture(ctx context.Context, name string, args ...string) ([]byte, error) {
	if r.capture != nil {
		return r.capture(ctx, name, args...)
	}
	return nil, errors.New("unexpected capture call")
}

func (r *blockingHealthRunner) callCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

// buildScopeTableJSON converts a rendered OpenWrt scope batch into the nft -j
// table dump shape expected by netfilter.Firewall.VerifyOpenWrtScope.
func buildScopeTableJSON(t *testing.T, plan netfilter.Plan) []byte {
	t.Helper()
	var batch string
	capture := firewallPlanRunner{
		run: func(_ context.Context, input, _ string, _ ...string) error {
			batch = input
			return nil
		},
	}
	fw := &netfilter.Firewall{Run: capture}
	var err error
	if plan.ScopeGuardOnly {
		err = fw.GuardOpenWrtScope(t.Context(), plan)
	} else {
		err = fw.InstallOpenWrtScope(t.Context(), plan)
	}
	if err != nil {
		t.Fatalf("render OpenWrt scope batch: %v", err)
	}

	type object = map[string]any
	dump := []object{
		{"metainfo": object{"json_schema_version": 1}},
		{"table": object{"family": "ip", "name": "keenproxy_scope"}},
	}
	var currentChain string
	for line := range strings.SplitSeq(batch, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "chain ") && strings.HasSuffix(trimmed, " {"):
			currentChain = strings.TrimSuffix(strings.TrimPrefix(trimmed, "chain "), " {")
		case strings.HasPrefix(trimmed, "type ") && currentChain != "":
			var kind, hook string
			var prio int
			if _, err := fmt.Sscanf(trimmed, "type %s hook %s priority %d;", &kind, &hook, &prio); err != nil {
				t.Fatalf("parse chain header %q: %v", trimmed, err)
			}
			dump = append(dump, object{"chain": object{
				"family": "ip", "table": "keenproxy_scope", "name": currentChain,
				"hook": hook, "type": kind, "prio": prio, "policy": "accept",
			}})
		case currentChain != "" && strings.Contains(trimmed, ` comment "`):
			_, quoted, ok := strings.Cut(trimmed, ` comment `)
			if !ok {
				continue
			}
			comment, err := strconv.Unquote(quoted)
			if err != nil {
				t.Fatalf("unquote rule comment %q: %v", quoted, err)
			}
			dump = append(dump, object{"rule": object{
				"family": "ip", "table": "keenproxy_scope", "chain": currentChain,
				"comment": comment, "expr": []object{{"match": object{}}},
			}})
		case trimmed == "}":
			currentChain = ""
		}
	}
	raw, err := json.Marshal(object{"nftables": dump})
	if err != nil {
		t.Fatalf("marshal scope dump: %v", err)
	}
	return raw
}

func nativeHealthyTProxyNFTReplies() map[string]string {
	const (
		inventory  = "nft -j -a list tables"
		hooks      = "nft -j -a -s list table ip keenproxy"
		ownedTable = `{"nftables":[{"table":{"family":"inet","name":"fw4","handle":1}},{"table":{"family":"ip","name":"keenproxy","handle":42,"comment":"keenproxy-managed-v1"}}]}`
		udpChain   = `,{"chain":{"family":"ip","table":"keenproxy","name":"udp_tproxy","type":"filter","hook":"prerouting","prio":-97,"policy":"accept","handle":10}}`
	)
	withUDP := strings.TrimSuffix(nftLifecycleInstalled, "]}") + udpChain + "]}"
	return map[string]string{
		inventory: ownedTable,
		hooks:     withUDP,
	}
}

func TestStatusDoesNotHoldLockDuringFirewallHealthy(t *testing.T) {
	runner := &blockingHealthRunner{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	released := false
	release := func() {
		if !released {
			released = true
			close(runner.release)
		}
	}
	defer release()

	d := &Daemon{
		opt: Options{Firewall: &netfilter.Firewall{Run: runner, IPTables: "iptables"}},
		cfg: &model.Config{
			Revision:  "rev-1",
			Intercept: model.Intercept{Mode: model.InterceptRedirect},
		},
		interceptionRuntime: interceptionRuntime{
			planOn: true,
			plan:   netfilter.Plan{Mode: model.InterceptRedirect},
		},
	}

	statusCh := make(chan Status, 1)
	go func() {
		statusCh <- d.Status(t.Context())
	}()

	select {
	case <-runner.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("Status did not invoke Firewall.Healthy before deadline")
	}

	cfgCh := make(chan *model.Config, 1)
	go func() {
		cfgCh <- d.Config()
	}()

	select {
	case cfg := <-cfgCh:
		if cfg == nil || cfg.Revision != "rev-1" {
			t.Fatalf("Config() = %+v, want revision rev-1", cfg)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Config() blocked while Firewall.Healthy was running inside Status")
	}

	release()

	select {
	case st := <-statusCh:
		if !st.Firewall || st.ConfigRevision != "rev-1" {
			t.Fatalf("Status = {Firewall:%t, ConfigRevision:%q}, want {Firewall:true, ConfigRevision:%q}",
				st.Firewall, st.ConfigRevision, "rev-1")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Status did not return after Firewall.Healthy unblocked")
	}
}

func TestStatusFirewallSnapshotConsistencyOnConcurrentUpdate(t *testing.T) {
	for _, tc := range []struct {
		name      string
		healthErr error
		guardOnly bool
		wantFW    bool
		wantScope string
	}{
		{
			name:      "healthy active scope keeps snapshot state",
			wantFW:    true,
			wantScope: openWrtScopeActive,
		},
		{
			name:      "healthy guarded scope keeps snapshot state",
			guardOnly: true,
			wantFW:    true,
			wantScope: openWrtScopeGuarded,
		},
		{
			name:      "unhealthy firewall degrades snapshot scope to unavailable",
			healthErr: errors.New("synthetic jump missing"),
			wantFW:    false,
			wantScope: openWrtScopeUnavailable,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, applied := scopeProjectionFixtures()
			dnsSrv := dnsfront.New(dnsfront.Config{Listen: "127.0.0.1:0"})
			if err := dnsSrv.Start(); err != nil {
				t.Fatalf("start ephemeral DNS server: %v", err)
			}
			t.Cleanup(func() { _ = dnsSrv.Close() })
			d.dns = dnsSrv
			d.cfg = applied
			d.planOn = true
			d.plan.Mode = model.InterceptRedirect
			d.plan.FWMark = 0x100
			d.plan.ScopeGuardOnly = tc.guardOnly
			d.plan.OpenWrtScope.Destinations = []netip.Prefix{netip.MustParsePrefix("10.77.0.80/32")}
			d.plan.OpenWrtScope.ExcludedSources = []netip.Prefix{netip.MustParsePrefix("10.77.0.10/32")}

			scopeDump := buildScopeTableJSON(t, d.plan)
			runner := &blockingHealthRunner{
				entered: make(chan struct{}),
				release: make(chan struct{}),
				err:     tc.healthErr,
				capture: func(_ context.Context, name string, args ...string) ([]byte, error) {
					if name == "nft" && strings.Join(args, " ") == "-j list table ip keenproxy_scope" {
						return scopeDump, nil
					}
					return nil, fmt.Errorf("unexpected capture: %s %v", name, args)
				},
			}
			released := false
			release := func() {
				if !released {
					released = true
					close(runner.release)
				}
			}
			defer release()
			d.opt.Firewall = &netfilter.Firewall{Run: runner, IPTables: "iptables"}

			statusCh := make(chan Status, 1)
			go func() {
				statusCh <- d.Status(t.Context())
			}()

			select {
			case <-runner.entered:
			case <-time.After(2 * time.Second):
				t.Fatal("Status did not invoke Firewall.Healthy before deadline")
			}

			// Mutate daemon state under d.mu while Status is inside Firewall.Healthy.
			// The in-flight Status call must remain consistent with its snapshot.
			d.mu.Lock()
			d.cfg = &model.Config{Revision: "rev-updated"}
			d.planOn = false
			d.plan = netfilter.Plan{}
			d.mu.Unlock()

			release()

			select {
			case st := <-statusCh:
				if st.ConfigRevision != "applied" || st.Firewall != tc.wantFW || st.OpenWrtScope != tc.wantScope {
					t.Fatalf("Status = {Rev:%q Firewall:%t Scope:%q}, want {Rev:%q Firewall:%t Scope:%q}",
						st.ConfigRevision, st.Firewall, st.OpenWrtScope, "applied", tc.wantFW, tc.wantScope)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("Status did not return after Firewall.Healthy unblocked")
			}
		})
	}
}

func TestStatusFirewallEdgeCases(t *testing.T) {
	t.Run("nil firewall does not panic and reports false", func(t *testing.T) {
		d, applied := scopeProjectionFixtures()
		d.dns = nil
		d.cfg = applied
		d.planOn = true
		d.opt.Firewall = nil

		st := d.Status(t.Context())
		if st.Firewall {
			t.Fatal("Status.Firewall = true, want false when Firewall is nil")
		}
		if st.OpenWrtScope != openWrtScopeUnavailable {
			t.Fatalf("Status.OpenWrtScope = %q, want %q", st.OpenWrtScope, openWrtScopeUnavailable)
		}
	})

	t.Run("nil firewall runner does not panic and reports false", func(t *testing.T) {
		d, applied := scopeProjectionFixtures()
		d.dns = nil
		d.cfg = applied
		d.planOn = true
		d.opt.Firewall = &netfilter.Firewall{}

		st := d.Status(t.Context())
		if st.Firewall {
			t.Fatal("Status.Firewall = true, want false when Firewall.Run is nil")
		}
		if st.OpenWrtScope != openWrtScopeUnavailable {
			t.Fatalf("Status.OpenWrtScope = %q, want %q", st.OpenWrtScope, openWrtScopeUnavailable)
		}
	})

	t.Run("inactive plan skips Healthy probe", func(t *testing.T) {
		runner := &blockingHealthRunner{}
		d := &Daemon{
			opt:                 Options{Firewall: &netfilter.Firewall{Run: runner, IPTables: "iptables"}},
			cfg:                 &model.Config{Revision: "idle"},
			interceptionRuntime: interceptionRuntime{planOn: false},
		}

		st := d.Status(t.Context())
		if st.Firewall {
			t.Fatal("Status.Firewall = true, want false when plan is inactive")
		}
		if runner.callCount() != 0 {
			t.Fatalf("Healthy probe called %d times, want 0", runner.callCount())
		}
	})

	t.Run("native nft tproxy route checked only when Healthy passes", func(t *testing.T) {
		for _, tc := range []struct {
			name            string
			nftHealthy      bool
			routeReady      bool
			routeErr        error
			wantFW          bool
			wantRouteChecks int
		}{
			{
				name:            "unhealthy nft skips route check",
				nftHealthy:      false,
				routeReady:      true,
				wantFW:          false,
				wantRouteChecks: 0,
			},
			{
				name:            "healthy nft with missing route",
				nftHealthy:      true,
				routeReady:      false,
				wantFW:          false,
				wantRouteChecks: 1,
			},
			{
				name:            "healthy nft with route error",
				nftHealthy:      true,
				routeErr:        errors.New("synthetic netlink error"),
				wantFW:          false,
				wantRouteChecks: 1,
			},
			{
				name:            "healthy nft with ready route",
				nftHealthy:      true,
				routeReady:      true,
				wantFW:          true,
				wantRouteChecks: 1,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				plan := netfilter.Plan{
					Backend:    model.FirewallBackendNFTables,
					Mode:       model.InterceptTProxy,
					Interfaces: []string{"br-lan"},
					DNSPort:    1053,
					TCPPort:    19080,
					UDPPort:    19081,
					FWMark:     0x100,
				}
				probe := &statusProbe{t: t, nft: map[string]string{
					"nft -j -a list tables": `{"nftables":[{"table":{"family":"inet","name":"fw4","handle":1}}]}`,
				}}
				if tc.nftHealthy {
					probe.nft = nativeHealthyTProxyNFTReplies()
				}
				routeChecks := 0
				d := &Daemon{
					opt: Options{Firewall: &netfilter.Firewall{Run: probe}},
					cfg: &model.Config{
						Revision: "nft-rev",
						Firewall: model.Firewall{Backend: model.FirewallBackendNFTables},
						Intercept: model.Intercept{
							Mode:       model.InterceptTProxy,
							FWMark:     0x100,
							RouteTable: 100,
						},
					},
					interceptionRuntime: interceptionRuntime{
						planOn: true,
						plan:   plan,
					},
					daemonHooks: daemonHooks{
						checkTProxyRoute: func(route netfilter.TProxyRoute) (bool, error) {
							routeChecks++
							if route != (netfilter.TProxyRoute{Mark: 0x100, Table: 100}) {
								t.Errorf("route = %+v, want {Mark:0x100 Table:100}", route)
							}
							return tc.routeReady, tc.routeErr
						},
					},
				}

				st := d.Status(t.Context())
				if st.Firewall != tc.wantFW {
					t.Fatalf("Status.Firewall = %t, want %t", st.Firewall, tc.wantFW)
				}
				if routeChecks != tc.wantRouteChecks {
					t.Fatalf("route checks = %d, want %d", routeChecks, tc.wantRouteChecks)
				}
			})
		}
	})
}

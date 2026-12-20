package daemon

import (
	"errors"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
)

func TestReselectWithRegression(t *testing.T) {
	firstProbe := &health{known: true, ok: true}
	failedProbe := &health{known: true}
	rollbackFault := errors.New("previous selector rollback")
	for _, reject := range []bool{false, true} {
		name := "committed selectors permit pruning"
		if reject {
			name = "subscription rejection stops before later selectors or pruning"
		}
		t.Run(name, func(t *testing.T) {
			d := &Daemon{
				cfg: &model.Config{
					Connections: []model.Connection{
						{ID: "a1"}, {ID: "a2"}, {ID: "disabled", Disabled: true},
						{ID: "feed-off-member", Subscription: "feed-off"}, {ID: "f-default", Subscription: "feed"},
						{ID: "m1", Subscription: "manual"}, {ID: "m2", Subscription: "manual"},
					},
					Subscriptions: []model.Subscription{{ID: "feed"}, {ID: "manual"}, {ID: "feed-off", Disabled: true}},
				},
				failover: failoverRuntime{
					chains: []compile.FailoverChain{
						{ID: "a1", Tag: "one", Chain: []string{"a1", "a2"}},
						{ID: "b1", Tag: "bound", Chain: []string{"b1", model.TargetDirect},
							BoundDirect: []compile.BoundDirectSelector{{Tag: "bound-source", Direct: "direct-source"}}},
						{ID: "c1", Tag: "three", Chain: []string{"c1", "c2"}},
						{ID: "d1", Tag: "default", Chain: []string{"d1", "d2"}},
						{ID: "e1", Tag: "unbound-rejected", Chain: []string{"e1", "e2"}},
					},
					active: map[string]string{
						"a1": "a2", "b1": model.TargetDirect, "c1": "withdrawn", "d1": "d1", "e1": "e2",
						"manual": "m2", "feed": "f-disabled-for-failover", "auto": "withdrawn", "keep-auto": "v2", "gone": "old-exit",
					},
					allDown: map[string]bool{"a1": true, "b1": true, "c1": true, "d1": true, "e1": true, "gone": true},
					health: map[string]*health{
						"a1": firstProbe, "f-default": firstProbe, "disabled": {}, "feed-off-member": {}, "withdrawn": {},
						"m1": firstProbe, "m2": failedProbe,
					},
					failoverErrors: map[string]error{"b1": rollbackFault},
				},
				subscriptions: subscriptionRuntime{
					subChains: []compile.SubscriptionChain{
						{ID: "manual", Tag: "manual-keep", Mode: model.SubscriptionManual, Selected: "m1",
							Members: []string{"m0", "m1", "m2"}, ManualOrder: []string{"m1", "m2"}},
						{ID: "feed", Tag: "manual-default", Mode: model.SubscriptionManual, Selected: "f-default",
							Members: []string{"f-disabled-for-failover", "f-default"}, ManualOrder: []string{"f-default"}},
						{ID: "auto", Tag: "auto-reset", Mode: model.SubscriptionAuto, Members: []string{"u1", "u2"}},
						{ID: "keep-auto", Tag: "auto-keep", Mode: model.SubscriptionAuto, Members: []string{"v1", "v2"}},
					},
				},
			}
			originalHealth := maps.Clone(d.failover.health)
			var calls [][2]string
			d.mu.Lock()
			defer d.mu.Unlock()
			err := d.reselectWith(func(group, member string) bool {
				if d.mu.TryLock() {
					d.mu.Unlock()
					t.Error("selector restore ran outside the caller's lock")
				}
				calls = append(calls, [2]string{group, member})
				return group != "unbound-rejected" && (!reject || group != "manual-default")
			})

			wantCalls := [][2]string{
				{"one", "a2"}, {"unbound-rejected", "e2"}, {"manual-keep", "m2"}, {"manual-default", "f-default"},
			}
			wantActive := map[string]string{
				"a1": "a2", "b1": model.TargetDirect, "c1": "c1", "d1": "d1", "e1": "e1",
				"manual": "m2", "feed": "f-default", "auto": "u1", "keep-auto": "v2",
			}
			wantDown := map[string]bool{"a1": true, "b1": true, "d1": true, "e1": true}
			wantHealth := map[string]*health{"a1": firstProbe, "f-default": firstProbe, "m1": firstProbe, "m2": failedProbe}
			if reject {
				if err == nil || !strings.Contains(err.Error(), `"feed"`) || !strings.Contains(err.Error(), `"f-default"`) {
					t.Errorf("restore error = %v, want the rejected subscription and member", err)
				}
				wantActive["feed"], wantActive["auto"], wantActive["gone"] = "f-disabled-for-failover", "withdrawn", "old-exit"
				wantDown["gone"] = true
				wantHealth = originalHealth
			} else {
				if err != nil {
					t.Errorf("restore error = %v, want a committed selection", err)
				}
				wantCalls = append(wantCalls, [2]string{"auto-reset", "u1"}, [2]string{"auto-keep", "v2"})
			}
			if !slices.Equal(calls, wantCalls) {
				t.Errorf("selector calls = %v, want %v", calls, wantCalls)
			}
			if !maps.Equal(d.failover.active, wantActive) || !maps.Equal(d.failover.allDown, wantDown) {
				t.Errorf("active = %v, all-down = %v; want %v, %v", d.failover.active, d.failover.allDown, wantActive, wantDown)
			}
			if !maps.Equal(d.failover.health, wantHealth) || !firstProbe.known || !firstProbe.ok {
				t.Errorf("probe state was lost or pruned at the wrong stage: %v, retained a1 = %+v", d.failover.health, firstProbe)
			}
			if !maps.Equal(d.failover.failoverErrors, map[string]error{"b1": rollbackFault}) {
				t.Errorf("unchanged generation lost its pending selector repair: %v", d.failover.failoverErrors)
			}
		})
	}
}

func TestDNSRecoveryChainRegression(t *testing.T) {
	for _, tc := range []struct {
		name, route, target, active           string
		pending, rollback, noConfig, disabled bool
		wantTag                               string
		wantOrder, wantFull, wantManualOrder  []string
	}{
		{name: "implicit regular primary", route: "connection", target: "a", wantTag: "fallback-a",
			wantOrder: []string{"a", "b", "c", model.TargetDirect}, wantFull: []string{"a", "b", "c", model.TargetDirect}},
		{name: "regular backup can only go down the chain", route: "connection", target: "a", active: "b", wantTag: "fallback-a",
			wantOrder: []string{"b", "c", model.TargetDirect}, wantFull: []string{"a", "b", "c", model.TargetDirect}},
		{name: "regular chain with one fallback", route: "connection", target: "other", active: "b", wantTag: "other-chain",
			wantOrder: []string{"b", "c"}, wantFull: []string{"b", "c"}},
		{name: "non-VPN Direct", route: "connection", target: "a", active: model.TargetDirect},
		{name: "non-VPN Block", route: "connection", target: "blocked", active: model.TargetBlock},
		{name: "active not in regular chain", route: "connection", target: "a", active: "outside"},
		{name: "regular chain has no fallback", route: "connection", target: "solo", active: "solo"},
		{name: "manual primary does not include unordered feed members", route: "connection", target: "feed", active: "m1",
			wantTag: "manual-feed", wantOrder: []string{"m1", "m2", "m3"}, wantFull: []string{"m1", "m2", "m3"}},
		{name: "manual backup can go up the chain", route: "connection", target: "feed", active: "m3",
			wantTag: "manual-feed", wantOrder: []string{"m3", "m1", "m2"}, wantFull: []string{"m3", "m1", "m2"},
			wantManualOrder: []string{"m1", "m2", "m3"}},
		{name: "manual recovery from the first backup", route: "connection", target: "feed", active: "m2",
			wantTag: "manual-feed", wantOrder: []string{"m2", "m1", "m3"}, wantFull: []string{"m2", "m1", "m3"}},
		{name: "manual order with one fallback", route: "connection", target: "other-feed", active: "p1",
			wantTag: "other-feed", wantOrder: []string{"p1", "p2"}, wantFull: []string{"p1", "p2"}},
		{name: "manual recovery from the only backup", route: "connection", target: "other-feed", active: "p2",
			wantTag: "other-feed", wantOrder: []string{"p2", "p1"}, wantFull: []string{"p2", "p1"},
			wantManualOrder: []string{"p1", "p2"}},
		{name: "manual active is not inferred", route: "connection", target: "feed"},
		{name: "manual active outside the manual order", route: "connection", target: "feed", active: "outside"},
		{name: "disabled active member", route: "connection", target: "feed", active: "m2", disabled: true},
		{name: "auto subscription cannot recover", route: "connection", target: "auto", active: "outside"},
		{name: "different DNS route", route: "direct", target: "a", active: "a"},
		{name: "dependencies not committed", route: "connection", target: "a", active: "a", pending: true},
		{name: "rollback pending", route: "connection", target: "a", active: "a", rollback: true},
		{name: "no live config", route: "connection", target: "a", active: "a", noConfig: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &Daemon{
				cfg: &model.Config{DNS: model.DNS{Route: tc.route, Connection: tc.target}, Connections: []model.Connection{
					{ID: "a"}, {ID: "b"}, {ID: "c"}, {ID: "solo"},
					{ID: "m1", Subscription: "feed"}, {ID: "m2", Subscription: "feed", Disabled: tc.disabled},
					{ID: "m3", Subscription: "feed"}, {ID: "outside", Subscription: "feed"},
					{ID: "p1", Subscription: "other-feed"}, {ID: "p2", Subscription: "other-feed"},
				}},
				failover: failoverRuntime{
					chains: []compile.FailoverChain{
						{ID: "other", Tag: "other-chain", Chain: []string{"b", "c"}},
						{ID: "a", Tag: "fallback-a", Chain: []string{"a", "b", "c", model.TargetDirect},
							BoundDirect: []compile.BoundDirectSelector{{Tag: "src-a", Direct: "src-direct"}}},
						{ID: "solo", Tag: "no-backup", Chain: []string{"solo"}},
						{ID: "blocked", Tag: "fallback-blocked", Chain: []string{model.TargetBlock, model.TargetDirect}},
					},
					active: map[string]string{"other": "b", "other-feed": "p1"},
				},
				subscriptions: subscriptionRuntime{
					subChains: []compile.SubscriptionChain{
						{ID: "other-feed", Tag: "other-feed", Mode: model.SubscriptionManual,
							Members: []string{"p1", "p2"}, ManualOrder: []string{"p1", "p2"}},
						{ID: "feed", Tag: "manual-feed", Mode: model.SubscriptionManual,
							Members: []string{"outside", "m1", "m2", "m3"}, ManualOrder: []string{"m1", "m2", "m3"}},
						{ID: "auto", Tag: "auto-feed", Mode: model.SubscriptionAuto, Members: []string{"outside", "m1"}},
					},
				},
				interceptionRuntime: interceptionRuntime{dependenciesPending: tc.pending},
			}
			d.failover.setActiveLocked(tc.target, tc.active)
			if tc.rollback {
				d.apply.rollbackPending = &model.Config{}
			}
			if tc.noConfig {
				d.cfg = nil
			}
			d.mu.Lock()
			defer d.mu.Unlock()
			fc, chain := d.dnsRecoveryChainLocked()
			want := compile.FailoverChain{}
			if tc.wantTag != "" {
				want = compile.FailoverChain{ID: tc.target, Tag: tc.wantTag, Chain: tc.wantFull}
				if tc.wantTag == "fallback-a" {
					want.BoundDirect = []compile.BoundDirectSelector{{Tag: "src-a", Direct: "src-direct"}}
				}
			}
			if !reflect.DeepEqual(fc, want) || !reflect.DeepEqual(chain, tc.wantOrder) {
				t.Fatalf("recovery selector and order = %+v, %v; want %+v, %v", fc, chain, want, tc.wantOrder)
			}
			if tc.wantManualOrder != nil {
				chain[0] = "probe-local"
				for _, sc := range d.subscriptions.subChains {
					if sc.ID == tc.target && !slices.Equal(sc.ManualOrder, tc.wantManualOrder) {
						t.Errorf("configured manual order = %v after recovery, want %v", sc.ManualOrder, tc.wantManualOrder)
					}
				}
			}
		})
	}

	t.Run("stale probe cannot use retained DNS cache", func(t *testing.T) {
		resolver := new(dnsfront.Server)
		ip := netip.MustParseAddr("192.0.2.77")
		d := &Daemon{
			cfg: &model.Config{DNS: model.DNS{Route: "connection", Connection: "a"},
				Connections: []model.Connection{{ID: "a"}, {ID: "b"}, {ID: "c"}, {ID: "d", Disabled: true}}},
			interceptionRuntime: interceptionRuntime{dns: resolver},
			failover: failoverRuntime{
				probeTargetGeneration: 1,
				probeAddr:             probeAddress{name: "probe.example.", ip: ip, resolver: resolver},
				chains: []compile.FailoverChain{{
					ID: "a", Tag: "fallback-a", Chain: []string{"a", "b", "d", "c", model.TargetDirect},
				}},
			},
		}
		old := probeTarget{host: "probe.example", addr: probeAddress{resolver: resolver}, generation: 1}
		probed := []string{"c", "a", model.TargetDirect, "outside", "b", "d"}
		ready := make(chan struct{})
		done := make(chan bool, 1)
		d.mu.Lock()
		go func() {
			close(ready)
			got, members := d.recoveryProbeTarget(old, probed)
			done <- got == old && members == nil
		}()
		<-ready
		// Invalidate the cycle without replacing the resolver or retained address.
		d.failover.probeTargetGeneration = 2
		d.mu.Unlock()
		if !<-done {
			t.Error("old probe was offered recovery using the current generation")
		}
		fresh := old
		fresh.generation = 2
		want := fresh
		want.recovery, want.addr.ip = true, ip
		got, members := d.recoveryProbeTarget(fresh, probed)
		if got != want || !slices.Equal(members, []string{"a", "b", "c"}) {
			t.Errorf("current probe recovery = %v %v, want %v [a b c]", got, members, want)
		}
	})
}

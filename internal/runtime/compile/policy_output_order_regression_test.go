package compile

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestConnectionOutboundOrder(t *testing.T) {
	direct := obj{"tag": "direct", "type": "direct"}
	block := obj{"tag": "block", "type": "block"}
	ready := obj{"tag": "ready", "type": "socks"}
	paused := obj{"tag": "paused-member", "type": "selector", "outbounds": []string{"block"}}
	disabled := obj{"tag": "disabled", "type": "selector", "outbounds": []string{"block"}}
	failover := obj{
		"tag": "failover-ready", "type": "selector", "outbounds": []string{"ready", "direct"},
		"default": "ready", "interrupt_exist_connections": true,
	}
	stoppedFailover := obj{
		"tag": "failover-stopped", "type": "selector", "outbounds": []string{"block"},
		"default": "block", "interrupt_exist_connections": true,
	}
	feed := obj{
		"tag": "subscription-active", "type": "selector", "outbounds": []string{"ready", "backup"},
		"default": "ready", "interrupt_exist_connections": false,
	}
	stoppedFeed := obj{
		"tag": "subscription-paused", "type": "selector", "outbounds": []string{"block"},
		"default": "block", "interrupt_exist_connections": false,
	}
	for _, tt := range []struct {
		name        string
		stalePin    bool
		detourBlock bool
		stopChain   bool
		stopFeed    bool
		want        []obj
	}{
		{"working_pin", false, false, false, false, []obj{direct, ready, paused, disabled, failover, feed}},
		{"missing_pin", true, false, true, true, []obj{direct, ready, paused, disabled, block, failover, stoppedFailover, feed, stoppedFeed}},
		{"fallback_first_needs_block", false, false, true, true, []obj{direct, ready, paused, disabled, failover, block, stoppedFailover, feed, stoppedFeed}},
		{"subscription_first_needs_block", false, false, false, true, []obj{direct, ready, paused, disabled, failover, feed, block, stoppedFeed}},
		{"detour_already_declared_block", true, true, true, true, []obj{direct, ready, block, paused, disabled, failover, stoppedFailover, feed, stoppedFeed}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &model.Config{
				Connections: []model.Connection{
					{ID: "ready", Subscription: "active"}, {ID: "paused-member", Subscription: "paused"}, {ID: "disabled", Disabled: true},
				},
				Subscriptions: []model.Subscription{{ID: "active"}, {ID: "paused", Disabled: true}},
				OpenWrtScope:  &model.OpenWrtScope{Group: "scoped"},
				Groups: []model.Group{
					{Name: "global", Target: "block"},
					{Name: "scoped", Target: "active", SubscriptionMember: "gone"},
					{Name: "disabled", Target: "active", SubscriptionMember: "gone", Disabled: true},
					{Name: "pin", Target: "active", SubscriptionMember: "ready"},
				},
			}
			if tt.stalePin {
				cfg.Groups[3].SubscriptionMember = "gone"
			}
			tags := map[string]string{"paused-member": "block", "disabled": "block"}
			// Leave spare capacity to catch writes into the caller's backing array.
			raw := make([]obj, 4)
			raw[0] = obj{"tag": "ready", "type": "socks"}
			n := 1
			if tt.detourBlock {
				raw[1] = obj{"tag": "block", "type": "block"}
				n++
			}
			chains := []FailoverChain{{Tag: "failover-ready", Chain: []string{"ready", "direct"}}}
			if tt.stopChain {
				chains = append(chains, FailoverChain{Tag: "failover-stopped", Chain: []string{"block"}})
			}
			feeds := []SubscriptionChain{{Tag: "subscription-active", Members: []string{"ready", "backup"}}}
			if tt.stopFeed {
				feeds = append(feeds, SubscriptionChain{Tag: "subscription-paused", Members: []string{"block"}})
			}
			got := connectionOutbounds(cfg, connOut{outbounds: raw[:n], blockedDetour: tt.detourBlock}, chains, feeds, tags)
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("outbounds = %#v, want %#v", got, tt.want)
			}
			for i, out := range raw[:n] {
				if !reflect.DeepEqual(out, tt.want[i+1]) {
					t.Errorf("compiled input %d changed: %#v", i, out)
				}
			}
			for _, spare := range raw[n:] {
				if spare != nil {
					t.Errorf("wrote through outbound input's spare capacity: %#v", raw)
				}
			}
		})
	}
}

func TestBoundClientMembershipProjection(t *testing.T) {
	t.Run("quarantine_removes_conflicts", func(t *testing.T) {
		network := netip.MustParsePrefix("198.51.100.0/24")
		d := newDirectRouting(&model.Config{}, nil, nil)
		networks := []policy{
			{source: network, mode: model.ModeFull, target: "exit", directSource: model.DirectSource{IPv4: "192.0.2.1"}},
			{source: network, mode: model.ModeSplit, directSource: model.DirectSource{IPv4: "192.0.2.2"}},
		}
		clients := []policy{
			{source: netip.MustParsePrefix("198.51.100.20/32"), mode: model.ModeSplit, class: "clients-profile-4", systemOverrideNetwork: 2},
			{source: netip.MustParsePrefix("198.51.100.10/32"), mode: model.ModeSplit, class: "clients-profile-4", systemOverrideNetwork: 2},
			{source: netip.MustParsePrefix("198.51.100.11/32"), mode: model.ModeSplit, class: "clients-profile-4", systemOverrideNetwork: 2},
			{source: netip.MustParsePrefix("198.51.100.30/32"), mode: model.ModeSplit, systemOverrideNetwork: 1},
			{source: netip.MustParsePrefix("198.51.100.40/32"), mode: model.ModeSplit},
		}
		bound := []string{"198.51.100.11/32", "198.51.100.21/32", "198.51.100.22/32"}
		classes := []clientSourceClass{
			{tag: "clients-split", sources: []string{"198.51.100.30/32", "198.51.100.40/32"}},
			{tag: "clients-source-kept", base: "clients-split", sources: bound},
			{tag: "clients-source-dropped", base: "clients-split", sources: []string{"198.51.100.11/32", "198.51.100.22/32"}},
		}
		got := d.boundClientMembers(classes, clients, networks, []string{"198.51.100.11/32", "198.51.100.22/32"})
		want := map[string][]string{
			"clients-profile-4":   {"198.51.100.10/32", "198.51.100.20/32"},
			"clients-source-kept": {"198.51.100.21/32"},
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("quarantine membership = %v, want %v", got, want)
		}
		got["clients-source-kept"][0] = "198.51.100.99/32"
		if !slices.Equal(bound, []string{"198.51.100.11/32", "198.51.100.21/32", "198.51.100.22/32"}) {
			t.Errorf("quarantine changed input class: %v", bound)
		}
	})
	t.Run("no_conflicts", func(t *testing.T) {
		d := newDirectRouting(&model.Config{}, nil, nil)
		classes := []clientSourceClass{
			{tag: "clients-source-kept", base: "clients-split", sources: []string{"198.51.100.10/32", "198.51.100.20/32"}},
			{tag: "clients-source-empty", base: "clients-split"},
		}
		want := map[string][]string{"clients-source-kept": {"198.51.100.10/32", "198.51.100.20/32"}}
		if got := d.boundClientMembers(classes, nil, nil, nil); !reflect.DeepEqual(got, want) {
			t.Errorf("uncontested membership = %v, want %v", got, want)
		}
		if got := d.boundClientMembers(classes[1:], nil, nil, nil); got != nil {
			t.Errorf("empty quarantine membership = %v, want nil", got)
		}
	})
}

func TestSourceRuleOrderAndMatching(t *testing.T) {
	t.Run("adjacent_policy_runs", func(t *testing.T) {
		d := newDirectRouting(&model.Config{}, nil, map[string]string{"exit": "failover-exit"})
		bound := model.DirectSource{IPv4: "192.0.2.1"}
		policies := []policy{
			{source: netip.MustParsePrefix("198.51.100.20/32"), mode: model.ModeFull, target: "exit", directSource: bound},
			{source: netip.MustParsePrefix("198.51.100.10/32"), mode: model.ModeFull, target: "exit"},
			{source: netip.MustParsePrefix("198.51.100.0/24"), mode: model.ModeOff, directSource: bound},
			{source: netip.MustParsePrefix("203.0.113.0/24"), mode: model.ModeFull, target: "exit"},
			{source: netip.MustParsePrefix("192.0.2.0/25"), mode: model.ModeFull, target: "direct", directSource: bound},
			{source: netip.MustParsePrefix("192.0.2.0/24"), mode: model.ModeFull, target: "direct"},
		}
		want := []obj{
			{"source_ip_cidr": []string{"198.51.100.10/32", "198.51.100.20/32"}, "outbound": "failover-exit"},
			{"source_ip_cidr": []string{"198.51.100.0/24"}, "outbound": "direct"},
			{"source_ip_cidr": []string{"203.0.113.0/24"}, "outbound": "failover-exit"},
			{"source_ip_cidr": []string{"192.0.2.0/25"}, "outbound": "direct-source-192.0.2.1_"},
			{"source_ip_cidr": []string{"192.0.2.0/24"}, "outbound": "direct"},
		}
		if got := d.sourceRules(policies, nil); !reflect.DeepEqual(got, want) {
			t.Errorf("ordered source rules = %#v, want %#v", got, want)
		}
	})
	t.Run("split_destination_tiers", func(t *testing.T) {
		d := newDirectRouting(&model.Config{}, nil, map[string]string{"exit": "failover-exit"})
		policies := []policy{{
			source: netip.MustParsePrefix("198.51.100.0/24"), mode: model.ModeSplit,
			directSource: model.DirectSource{IPv4: "192.0.2.2"},
		}}
		groups := []groupSet{
			{tags: []string{"explicit"}, target: "exit"},
			{tags: []string{"dns-answer"}, target: "exit", dns: true},
			{tags: []string{"native"}, target: "exit", native: true},
			{tags: []string{"geoip-ca", "geoip-us"}, target: "direct", invert: true},
		}
		src := []string{"198.51.100.0/24"}
		matchSrc := obj{"source_ip_cidr": src}
		want := []obj{
			{"source_ip_cidr": src, "rule_set": []string{"explicit"}, "outbound": "failover-exit"},
			{"type": "logical", "mode": "and", "rules": []obj{matchSrc, {
				"type": "logical", "mode": "and", "rules": []obj{
					{"rule_set": []string{"dns-answer"}}, {"domain_regex": []string{".+"}, "invert": true},
				},
			}}, "outbound": "failover-exit"},
			{"type": "logical", "mode": "and", "rules": []obj{matchSrc, {"rule_set": []string{"native"}}}, "outbound": "failover-exit"},
			{"type": "logical", "mode": "and", "rules": []obj{matchSrc, {"rule_set": []string{"geoip-ca", "geoip-us"}, "invert": true}}, "outbound": "direct-source-192.0.2.2_"},
			{"source_ip_cidr": src, "outbound": "direct-source-192.0.2.2_"},
		}
		if got := d.sourceRules(policies, groups); !reflect.DeepEqual(got, want) {
			t.Errorf("ordered split rules = %#v, want %#v", got, want)
		}
	})
}

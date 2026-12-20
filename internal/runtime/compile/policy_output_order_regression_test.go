package compile

import (
	"net/netip"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
			require.Equal(t, tt.want, got, "outbounds")
			for i, out := range raw[:n] {
				assert.Equal(t, tt.want[i+1], out, "compiled input %d changed", i)
			}
			for _, spare := range raw[n:] {
				assert.Nil(t, spare, "wrote through outbound input's spare capacity: %#v", raw)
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
		require.Equal(t, want, got, "quarantine membership")
		got["clients-source-kept"][0] = "198.51.100.99/32"
		assert.Equal(t, []string{"198.51.100.11/32", "198.51.100.21/32", "198.51.100.22/32"}, bound, "quarantine changed input class")
	})
	t.Run("no_conflicts", func(t *testing.T) {
		d := newDirectRouting(&model.Config{}, nil, nil)
		classes := []clientSourceClass{
			{tag: "clients-source-kept", base: "clients-split", sources: []string{"198.51.100.10/32", "198.51.100.20/32"}},
			{tag: "clients-source-empty", base: "clients-split"},
		}
		want := map[string][]string{"clients-source-kept": {"198.51.100.10/32", "198.51.100.20/32"}}
		assert.Equal(t, want, d.boundClientMembers(classes, nil, nil, nil), "uncontested membership")
		assert.Nil(t, d.boundClientMembers(classes[1:], nil, nil, nil), "empty quarantine membership")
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
		assert.Equal(t, want, d.sourceRules(policies, nil), "ordered source rules")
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
		assert.Equal(t, want, d.sourceRules(policies, groups), "ordered split rules")
	})
}

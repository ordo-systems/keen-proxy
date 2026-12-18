package model

import (
	"slices"
	"strings"
	"testing"
)

func TestActivationSurvivesRestoreAndParentToggle(t *testing.T) {
	cfg := &Config{Groups: []Group{{Name: "rules", Target: TargetDirect, Disabled: true, Entries: []string{"Example.COM", "192.0.2.0/24"}, DisabledEntries: []string{"*.example.com"}}}}
	cfg.Defaults()
	raw, err := cfg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	g := &restored.Groups[0]
	if got := slices.Collect(g.ActiveEntries()); len(got) != 0 {
		t.Fatalf("parent off entries = %v", got)
	}
	g.Disabled = false
	if got := slices.Collect(g.ActiveEntries()); !slices.Equal(got, []string{"192.0.2.0/24"}) {
		t.Fatalf("restored child state = %v", got)
	}
	if !slices.Equal(g.Entries, cfg.Groups[0].Entries) || !slices.Equal(g.DisabledEntries, cfg.Groups[0].DisabledEntries) {
		t.Fatal("activation rewrote source values")
	}
}

func TestDisabledDNSReferenceRemainsValidAndStrict(t *testing.T) {
	cfg := &Config{Connections: []Connection{{ID: "vpn", Type: ConnLink, Link: "socks5://203.0.113.1:1080", Disabled: true}}}
	cfg.Defaults()
	cfg.DNS = DNS{Route: "connection", Connection: "vpn", Failure: "strict", Listen: "127.0.0.1:5354", Upstreams: []string{"https://1.1.1.1/dns-query"}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := cfg.ActiveChain("vpn"); !slices.Equal(got, []string{TargetBlock}) {
		t.Fatalf("chain = %v", got)
	}
	cfg.Connections[0].Fallback = TargetDirect
	if err := cfg.Validate(); err == nil {
		t.Fatal("strict DNS acquired a direct fallback")
	}
}

func TestFailoverSelectorTagCollision(t *testing.T) {
	for _, state := range []string{"fallback", "disabled", "disabled feed"} {
		t.Run(state, func(t *testing.T) {
			cfg := &Config{Connections: []Connection{
				{ID: "vpn", Type: ConnLink, Link: "socks5://203.0.113.1:1080"},
				{ID: "failover-vpn", Type: ConnLink, Link: "socks5://203.0.113.2:1080"},
			}}
			cfg.Defaults()
			if err := cfg.Validate(); err != nil {
				t.Fatalf("ID without a generated collision must be allowed: %v", err)
			}
			switch state {
			case "fallback":
				cfg.Connections[0].Fallback = TargetDirect
			case "disabled":
				cfg.Connections[0].Disabled = true
			case "disabled feed":
				cfg.Subscriptions = []Subscription{{ID: "feed", URL: "https://example.com/feed", Mode: SubscriptionAuto, Disabled: true}}
				cfg.Connections[0].Subscription = "feed"
			}
			if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), `failover selector tag "failover-vpn" collides`) {
				t.Fatalf("unexpected validation result: %v", err)
			}
		})
	}
	t.Run("empty id", func(t *testing.T) {
		assertPolicyValidation(t, func(c *Config) {
			c.Connections = []Connection{
				{ID: "", Type: ConnSingBox, Outbound: map[string]any{"type": "direct"}, Disabled: true},
				{ID: "failover-", Type: ConnSingBox, Outbound: map[string]any{"type": "direct"}},
			}
		}, `connections[0]: empty id
  connections[0] "": failover selector tag "failover-" collides with a connection id`)
	})
}

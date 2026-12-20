package model

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestActivationSurvivesRestoreAndParentToggle(t *testing.T) {
	cfg := &Config{Groups: []Group{{Name: "rules", Target: TargetDirect, Disabled: true, Entries: []string{"Example.COM", "192.0.2.0/24"}, DisabledEntries: []string{"*.example.com"}}}}
	cfg.Defaults()
	raw, err := cfg.Marshal()
	require.NoError(t, err)
	restored, err := Parse(raw)
	require.NoError(t, err)
	g := &restored.Groups[0]
	require.Empty(t, slices.Collect(g.ActiveEntries()), "parent off entries")
	g.Disabled = false
	require.Equal(t, []string{"192.0.2.0/24"}, slices.Collect(g.ActiveEntries()), "restored child state")
	require.Equal(t, cfg.Groups[0].Entries, g.Entries, "activation rewrote source values")
	require.Equal(t, cfg.Groups[0].DisabledEntries, g.DisabledEntries, "activation rewrote source values")
}

func TestDisabledDNSReferenceRemainsValidAndStrict(t *testing.T) {
	cfg := &Config{Connections: []Connection{{ID: "vpn", Type: ConnLink, Link: "socks5://203.0.113.1:1080", Disabled: true}}}
	cfg.Defaults()
	cfg.DNS = DNS{Route: "connection", Connection: "vpn", Failure: "strict", Listen: "127.0.0.1:5354", Upstreams: []string{"https://1.1.1.1/dns-query"}}
	require.NoError(t, cfg.Validate())
	require.Equal(t, []string{TargetBlock}, cfg.ActiveChain("vpn"), "chain")
	cfg.Connections[0].Fallback = TargetDirect
	require.Error(t, cfg.Validate(), "strict DNS acquired a direct fallback")
}

func TestFailoverSelectorTagCollision(t *testing.T) {
	for _, state := range []string{"fallback", "disabled", "disabled feed"} {
		t.Run(state, func(t *testing.T) {
			cfg := &Config{Connections: []Connection{
				{ID: "vpn", Type: ConnLink, Link: "socks5://203.0.113.1:1080"},
				{ID: "failover-vpn", Type: ConnLink, Link: "socks5://203.0.113.2:1080"},
			}}
			cfg.Defaults()
			require.NoError(t, cfg.Validate(), "ID without a generated collision must be allowed")
			switch state {
			case "fallback":
				cfg.Connections[0].Fallback = TargetDirect
			case "disabled":
				cfg.Connections[0].Disabled = true
			case "disabled feed":
				cfg.Subscriptions = []Subscription{{ID: "feed", URL: "https://example.com/feed", Mode: SubscriptionAuto, Disabled: true}}
				cfg.Connections[0].Subscription = "feed"
			}
			require.ErrorContains(t, cfg.Validate(), `failover selector tag "failover-vpn" collides`, "unexpected validation result")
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

package model

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOpenWrtScopeValidationAndRoundTrip(t *testing.T) {
	cfg := &Config{}
	cfg.Defaults()
	cfg.LAN.Interface = "work-in"
	cfg.LAN.WAN = "wan"
	cfg.Intercept.Mode = InterceptTProxy
	cfg.Groups = []Group{{Name: "Work", Target: "work-vpn", Entries: []string{"work.example", "10.77.0.0/24"}}}
	cfg.Connections = []Connection{{ID: "work-vpn", Type: ConnSingBox, Outbound: map[string]any{"type": "direct", "bind_interface": "oc-work"}}}
	cfg.OpenWrtScope = &OpenWrtScope{Ingress: "work-in", Group: "Work", DNSListen: "192.0.2.5:15354", DNSUpstream: "udp://10.77.0.53", TCPPort: 18082, ReplyMark: 12}
	require.NoError(t, cfg.Validate())
	got := cfg.Clone()
	require.NotNil(t, got.OpenWrtScope, "round trip lost scoped route")
	require.Equal(t, *cfg.OpenWrtScope, *got.OpenWrtScope, "round trip lost scoped route")
	require.NotNil(t, got.OpenWrtGroup(), "round trip lost scoped route")
	require.Equal(t, "work-vpn", got.OpenWrtGroup().Target, "round trip lost scoped route")
	for _, tc := range []struct {
		name, prefix, want string
	}{
		{"non-private prefix", "203.0.113.0/24", "wholly within a private IPv4 range"},
		{"overlapping private prefix", "172.16.0.0/24", "overlaps the scoped DNS listener"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := cfg.Clone()
			c.OpenWrtScope.DNSListen = "172.16.0.5:15354"
			g := &c.Groups[0]
			g.Entries = append(g.Entries, tc.prefix)
			require.ErrorContains(t, c.Validate(), tc.want, "active prefix %q", tc.prefix)
			g.DisabledEntries = []string{tc.prefix}
			require.NoError(t, c.Validate(), "disabled prefix %q", tc.prefix)
		})
	}
	for _, tc := range []struct {
		name string
		edit func(*Config)
		want string
	}{
		{"native firewall", func(c *Config) { c.Firewall.Backend = "nftables" }, "openwrt_scope: cannot be combined with firewall.backend nftables"},
		{"wrong inlet", func(c *Config) { c.OpenWrtScope.Ingress = "not-lan" }, "openwrt_scope.ingress"},
		{"WAN inlet", func(c *Config) { c.LAN.WAN = c.OpenWrtScope.Ingress }, "openwrt_scope.ingress"},
		{"additional WAN inlet", func(c *Config) { c.LAN.AdditionalWANs = []string{c.OpenWrtScope.Ingress} }, "openwrt_scope.ingress"},
		{"legacy NDMS", func(c *Config) { c.NDMSPolicy = "Policy0" }, "cannot be combined with Keenetic NDMS"},
		{"NDMS profiles", func(c *Config) { c.NDMSProfiles = []NDMSProfile{{ID: "Policy0"}} }, "cannot be combined with Keenetic NDMS"},
		{"public resolver", func(c *Config) { c.OpenWrtScope.DNSUpstream = "udp://203.0.113.53" }, "openwrt_scope.dns_upstream"},
		{"zero resolver port", func(c *Config) { c.OpenWrtScope.DNSUpstream = "udp://10.77.0.53:0" }, "openwrt_scope.dns_upstream"},
		{"resolver user information", func(c *Config) { c.OpenWrtScope.DNSUpstream = "udp://user:pass@10.77.0.53" }, "openwrt_scope.dns_upstream"},
		{"unbounded prefix", func(c *Config) { c.Groups[0].Entries[1] = "10.0.0.0/7" }, "wholly within a private IPv4 range"},
		{"carrier NAT prefix", func(c *Config) { c.Groups[0].Entries[1] = "100.64.10.0/24" }, "wholly within a private IPv4 range"},
		{"IPv6 private prefix", func(c *Config) { c.Groups[0].Entries[1] = "fd00::/64" }, "wholly within a private IPv4 range"},
		{"local DNS address", func(c *Config) { c.OpenWrtScope.DNSListen = "10.77.0.5:15354" }, "overlaps the scoped DNS listener"},
		{"WAN interface", func(c *Config) { c.Connections[0].Outbound["bind_interface"] = c.LAN.WAN }, "bound to a separate tunnel interface"},
		{"additional WAN interface", func(c *Config) {
			c.LAN.AdditionalWANs = []string{"oc-work"}
		}, "bound to a separate tunnel interface"},
		{"native rules reserved for Split", func(c *Config) {
			c.NativeRuleSets = []NativeRuleSet{{ID: "work", Name: "Work", Digest: nativeTestDigest}}
			c.Groups[0].NativeRuleSets = []string{"work"}
		}, "ordinary Split"},
		{"subscription member", func(c *Config) {
			c.Connections[0].Subscription = "feed"
			c.Subscriptions = []Subscription{{ID: "feed", URL: "https://feed.example", Disabled: true}}
		}, "enabled standalone direct outbound"},
		{"direct fallback", func(c *Config) { c.Connections[0].Fallback = TargetDirect }, "without fallback"},
		{"interception mark", func(c *Config) { c.OpenWrtScope.ReplyMark = c.Intercept.FWMark }, "openwrt_scope.reply_mark"},
		{"zero conntrack zone", func(c *Config) { c.OpenWrtScope.ReplyMark = 1 << 16 }, "nonzero low 16 bits"},
		{"DNS port collision", func(c *Config) { c.DNS.Listen = "0.0.0.0:15354" }, "listener port 15354 is already used"},
		{"UDP fallback to scoped DNS", func(c *Config) {
			c.DNS.Route, c.DNS.Connection, c.DNS.Failure = "connection", "work-vpn", "direct"
			c.DNS.Upstreams = []string{"https://192.0.2.53/dns-query"}
			c.DNS.UDPFallback = "192.0.2.5:15354"
		}, "dns.udp_fallback: must not target a configured DNS listener"},
		{"scoped TCP port overlaps redirect range end", func(c *Config) { c.OpenWrtScope.TCPPort = 7932 }, "listener port 7932 is already used"},
		{"scoped DNS port overlaps redirect range", func(c *Config) { c.OpenWrtScope.DNSListen = "192.0.2.5:7903" }, "listener port 7903 is already used"},
		{"redirect range overlaps scoped DNS guard", func(c *Config) { c.Intercept.TCPPort = 22 }, "intercept.tcp_port"},
		{"reserved DNS port", func(c *Config) { c.OpenWrtScope.DNSListen = "192.0.2.5:53" }, "port 53 is reserved"},
		{"reserved TCP port", func(c *Config) { c.OpenWrtScope.TCPPort = 53 }, "openwrt_scope.tcp_port: port 53 is reserved"},
		{"ambiguous group", func(c *Config) { c.Groups = append(c.Groups, c.Groups[0]) }, "expected one enabled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := cfg.Clone()
			tc.edit(c)
			require.ErrorContains(t, c.Validate(), tc.want)
		})
	}
}

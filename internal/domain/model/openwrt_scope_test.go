package model

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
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
		{"NDMS DNS records", func(c *Config) { c.DNS.NDMSRecords = true }, "cannot be combined with Keenetic NDMS"},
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

func TestOpenWrtTargetValidationRegression(t *testing.T) {
	const targetError = "openwrt_scope.group: target must be an enabled standalone direct outbound bound to a separate tunnel interface, without fallback"
	for _, tc := range []struct {
		name string
		edit func(*Config, *Connection)
		want []string
	}{
		{name: "standalone_direct"},
		{
			name: "unrelated_direct_does_not_satisfy_target",
			edit: func(c *Config, _ *Connection) { c.Groups[0].Target = TargetDirect },
			want: []string{targetError},
		},
		{
			name: "eligible_duplicate_after_disabled_match",
			edit: func(c *Config, cn *Connection) {
				c.Connections = []Connection{*cn, *cn}
				c.Connections[0].Disabled = true
			},
			want: []string{`connections[1]: duplicate id "work-tunnel"`},
		},
		{
			name: "eligible_duplicate_before_disabled_match",
			edit: func(c *Config, cn *Connection) {
				c.Connections = []Connection{*cn, *cn}
				c.Connections[1].Disabled = true
			},
			want: []string{`connections[1]: duplicate id "work-tunnel"`},
		},
		{
			name: "wrong_connection_type",
			edit: func(_ *Config, cn *Connection) { cn.Type = ConnWireGuard },
			want: []string{targetError, `connection "work-tunnel": missing wireguard section`},
		},
		{
			name: "disabled",
			edit: func(_ *Config, cn *Connection) { cn.Disabled = true },
			want: []string{targetError},
		},
		{
			name: "subscription_member",
			edit: func(c *Config, cn *Connection) {
				c.Subscriptions = []Subscription{{ID: "feed", Mode: SubscriptionAuto, URL: "https://feed.example"}}
				cn.Subscription = "feed"
			},
			want: []string{targetError, `groups[0] "work": subscription member "work-tunnel" is managed by its feed; target the subscription instead`},
		},
		{
			name: "fallback",
			edit: func(_ *Config, cn *Connection) { cn.Fallback = TargetDirect },
			want: []string{targetError},
		},
		{
			name: "different_outbound_kind",
			edit: func(_ *Config, cn *Connection) { cn.Outbound["type"] = "socks" },
			want: []string{targetError},
		},
		{
			name: "extra_outbound_option",
			edit: func(_ *Config, cn *Connection) { cn.Outbound["tcp_fast_open"] = true },
			want: []string{targetError},
		},
		{
			name: "missing_binding",
			edit: func(_ *Config, cn *Connection) {
				cn.Outbound = map[string]any{"type": "direct", "tcp_fast_open": true}
			},
			want: []string{targetError},
		},
		{
			name: "non_string_binding",
			edit: func(_ *Config, cn *Connection) { cn.Outbound["bind_interface"] = 42 },
			want: []string{targetError},
		},
		{
			name: "invalid_interface_token",
			edit: func(_ *Config, cn *Connection) { cn.Outbound["bind_interface"] = "tunnel+" },
			want: []string{targetError},
		},
		{
			name: "loopback",
			edit: func(_ *Config, cn *Connection) { cn.Outbound["bind_interface"] = "lo" },
			want: []string{targetError},
		},
		{
			name: "primary_wan",
			edit: func(c *Config, _ *Connection) { c.LAN.WAN = "work-egress" },
			want: []string{targetError},
		},
		{
			name: "additional_wan",
			edit: func(c *Config, _ *Connection) { c.LAN.AdditionalWANs = []string{"work-egress"} },
			want: []string{targetError},
		},
		{
			name: "primary_ingress",
			edit: func(_ *Config, cn *Connection) { cn.Outbound["bind_interface"] = "work-ingress" },
			want: []string{targetError},
		},
		{
			name: "additional_ingress_after_entry_diagnostic",
			edit: func(c *Config, _ *Connection) {
				c.LAN.AdditionalInterfaces = []string{"work-egress"}
				c.Groups[0].Entries = append(c.Groups[0].Entries, "203.0.113.0/24")
			},
			want: []string{
				"openwrt_scope.group: destination prefixes must be wholly within a private IPv4 range",
				targetError,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := Config{
				LAN:       LAN{Interface: "work-ingress"},
				Intercept: Intercept{Mode: InterceptTProxy},
				OpenWrtScope: &OpenWrtScope{
					Ingress: "work-ingress", Group: "work", DNSListen: "192.0.2.5:15354",
					DNSUpstream: "udp://10.77.0.53", TCPPort: 18082, ReplyMark: 12,
				},
				Groups: []Group{{Name: "work", Target: "work-tunnel", Entries: []string{"work.example", "10.77.0.0/24"}}},
				Connections: []Connection{{
					ID: "work-tunnel", Type: ConnSingBox,
					Outbound: map[string]any{"type": "direct", "bind_interface": "work-egress"},
				}},
			}
			c.Defaults()
			if tc.edit != nil {
				tc.edit(&c, &c.Connections[0])
			}
			err := c.Validate()
			if len(tc.want) == 0 {
				assert.NoError(t, err)
				return
			}
			want := "invalid configuration:\n  " + strings.Join(tc.want, "\n  ")
			assert.EqualError(t, err, want)
		})
	}
}

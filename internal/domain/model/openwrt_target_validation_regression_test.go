package model

import (
	"strings"
	"testing"
)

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
				if err != nil {
					t.Errorf("Validate() = %v, want success", err)
				}
				return
			}
			want := "invalid configuration:\n  " + strings.Join(tc.want, "\n  ")
			if err == nil || err.Error() != want {
				t.Errorf("Validate() = %v, want %q", err, want)
			}
		})
	}
}

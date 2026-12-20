package model

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestInterceptionValidationDiagnostics(t *testing.T) {
	const budget = "lan.additional_interfaces: exceeds the multi-interface firewall rule budget; reduce interfaces, source policies or bypass rules"
	const topology = "fake_ip: requires TPROXY and a single ordinary LAN ingress"
	t.Run("independent failures stay in order after the bypass error", func(t *testing.T) {
		assertPolicyValidation(t, func(c *Config) {
			c.Intercept.Mode, c.Intercept.TCPPort, c.Intercept.RouteTable = "unknown", 822, 253
			c.DNS.BlockEncrypted, c.DNS.Listen = true, "192.0.2.53:0"
			c.Firewall.Backend = "nftables"
			for i := 1; i <= 2730; i++ {
				c.LAN.AdditionalInterfaces = append(c.LAN.AdditionalInterfaces, fmt.Sprintf("lan%d", i))
			}
			c.Groups = []Group{{Name: "domains", Target: "direct", FakeIP: true, Entries: []string{"*.wild.example", "active.example"}}}
			c.InterceptionBypass = []InterceptionBypass{{
				Name: "protected", Enabled: true, Interface: "lan1",
				Sources: []string{"192.0.2.0/24"}, Destinations: []string{"198.18.0.0/15"}, Protocols: []string{"tcp"},
			}}
		}, `intercept.mode: unknown mode "unknown"
  intercept.tcp_port: choose a TCP redirect range that excludes port 853 while dns.block_encrypted is enabled
  intercept.route_table: 253 outside range 1–252
  groups[0] "domains" fake_ip: "*.wild.example" must be a plain domain name (no wildcard or leading dot)
  interception_bypass: [0].destinations: reserved FakeIP range overlaps a protected destination (198.18.0.0/15)
  `+budget+`
  fake_ip: cannot be combined with firewall.backend nftables
  `+topology+`
  dns.listen: firewall.backend nftables requires a fixed nonzero port`)
	})
	t.Run("scoped bypass consumes the remaining firewall budget", func(t *testing.T) {
		assertPolicyValidation(t, func(c *Config) {
			c.Intercept.Mode, c.Intercept.RouteTable = InterceptTProxy, 252
			// 2730 ingresses including the primary leave room for four scoped returns.
			for i := 1; i < 2730; i++ {
				c.LAN.AdditionalInterfaces = append(c.LAN.AdditionalInterfaces, fmt.Sprintf("lan%d", i))
			}
			c.InterceptionBypass = []InterceptionBypass{{
				Name: "applications", Enabled: true, Interface: "lan1",
				Sources:      []string{"192.0.2.10"},
				Destinations: []string{"203.0.113.5", "203.0.113.1", "203.0.113.4", "203.0.113.2", "203.0.113.3"},
				Protocols:    []string{"tcp"},
			}}
		}, budget)
	})
	for _, tc := range []struct {
		name  string
		setup func(*Config)
		want  string
	}{
		{"ordinary TPROXY", func(c *Config) {}, ""},
		{"redirect alone", func(c *Config) { c.Intercept.Mode = InterceptRedirect }, topology},
		{"another ingress alone", func(c *Config) { c.LAN.AdditionalInterfaces = []string{"lan1"} }, topology},
		{"OpenWrt scope alone", func(c *Config) {
			c.Groups[0].Target = "carrier"
			c.Groups[0].Entries = append(c.Groups[0].Entries, "10.77.1.0/24")
			c.OpenWrtScope = &OpenWrtScope{Ingress: "br0", Group: "domains", DNSListen: "10.77.0.5:15354", DNSUpstream: "udp://10.77.0.53", TCPPort: 15355, ReplyMark: 0x10001}
			c.Connections = []Connection{{ID: "carrier", Type: ConnSingBox, Outbound: map[string]any{"type": "direct", "bind_interface": "demo0"}}}
		}, topology},
		{"nftables alone", func(c *Config) { c.Firewall.Backend = "nftables" }, "fake_ip: cannot be combined with firewall.backend nftables"},
		{"disabled FakeIP group", func(c *Config) {
			c.Groups[0].Disabled, c.Firewall.Backend = true, "nftables"
			c.Intercept.Mode, c.Intercept.TCPPort, c.Intercept.RouteTable = InterceptRedirect, 822, 0
			c.DNS.BlockEncrypted = false
		}, "intercept.route_table: 0 outside range 1–252"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertPolicyValidation(t, func(c *Config) {
				c.Intercept.Mode, c.Intercept.TCPPort, c.Intercept.RouteTable = InterceptTProxy, 821, 1
				c.DNS.BlockEncrypted = true
				c.Groups = []Group{{Name: "domains", Target: "direct", FakeIP: true, Entries: []string{"z.example", "a.example"}}}
				tc.setup(c)
			}, tc.want)
		})
	}
}

func TestConnectionPolicyValidationDiagnostics(t *testing.T) {
	t.Run("IDs then subscriptions then each connection's checks", func(t *testing.T) {
		assertPolicyValidation(t, func(c *Config) {
			c.Connections = []Connection{
				{ID: "", Type: ConnSingBox, Outbound: map[string]any{"type": "direct"}},
				{ID: "direct", Type: ConnSingBox, Outbound: map[string]any{"type": "direct"}},
				{ID: "block", Type: ConnSingBox, Outbound: map[string]any{"type": "direct"}},
				{ID: "edge", Type: ConnWireGuard, Detour: "missing-carrier", Fallback: "missing-fallback"},
				{ID: "failover-edge", Type: ConnSingBox, Outbound: map[string]any{"type": "direct", "opaque": map[string]any{"list": []string{"z", "a"}}}},
				{ID: "edge", Type: ConnSingBox, Outbound: map[string]any{"type": "direct"}},
			}
			c.Subscriptions = []Subscription{{ID: "edge", URL: "https://feed.example/list", Mode: "auto"}}
		}, `connections[0]: empty id
  connections[1]: id "direct" is reserved
  connections[2]: id "block" is reserved
  connections[5]: duplicate id "edge"
  subscriptions[0] "edge": id collides with a connection; targets share one namespace
  connection "edge": missing wireguard section
  connections[3] "edge": failover selector tag "failover-edge" collides with a connection id
  connections[3] "edge": detour: unknown connection "missing-carrier"
  connections[3] "edge": unknown fallback "missing-fallback"`)
	})
	t.Run("last duplicate supplies the router carrier", func(t *testing.T) {
		assertPolicyValidation(t, func(c *Config) {
			c.Connections = []Connection{
				{ID: "source", Type: ConnSingBox, Detour: "carrier", Outbound: map[string]any{
					"type": "socks", "server": "192.0.2.53", "server_port": 1080, "udp_over_tcp": map[string]any{"enabled": true},
				}},
				{ID: "carrier", Type: ConnSingBox, Outbound: map[string]any{"type": "direct"}},
				{ID: "carrier", Type: ConnSingBox, Outbound: map[string]any{"type": "direct", "bind_interface": "demo0"}},
			}
		}, `connections[2]: duplicate id "carrier"`)
	})
	t.Run("unbound direct cannot act as a router carrier", func(t *testing.T) {
		assertPolicyValidation(t, func(c *Config) {
			c.Connections = []Connection{
				{ID: "source", Type: ConnSingBox, Detour: "plain", Outbound: map[string]any{
					"type": "socks", "server": "192.0.2.53", "server_port": 1080, "udp_over_tcp": true,
				}},
				{ID: "plain", Type: ConnSingBox, Outbound: map[string]any{"type": "direct"}},
			}
		}, `connection "source": detour: only standalone WireGuard, AmneziaWG, VLESS links or raw VLESS outbounds are supported
  connections[0] "source": detour: "plain" must be a standalone WireGuard or AmneziaWG connection or a standalone router-interface connection`)
	})
	t.Run("only referenced native carriers require a literal peer", func(t *testing.T) {
		assertPolicyValidation(t, func(c *Config) {
			for _, id := range []string{"unused", "carrier"} {
				c.Connections = append(c.Connections, Connection{ID: id, Type: ConnWireGuard, WireGuard: &WireGuard{
					Address: []string{"192.0.2.1/32"}, Peer: WGPeer{Endpoint: "peer.example:51820"},
				}})
			}
			c.Connections = append(c.Connections, Connection{ID: "source", Type: ConnSingBox, Detour: "carrier", Outbound: map[string]any{
				"type": "vless", "server": "192.0.2.53", "server_port": 443,
			}})
		}, `connection "unused": empty private_key
  connection "unused": empty peer.public_key
  connection "carrier": empty private_key
  connection "carrier": empty peer.public_key
  connection "carrier": detour: carrier peer Endpoint must be an IP literal with a port from 1 to 65535`)
	})
	t.Run("disabled members reserve the same selector as disabled connections", func(t *testing.T) {
		assertPolicyValidation(t, func(c *Config) {
			c.Subscriptions = []Subscription{{ID: "off", URL: "https://feed.example/list", Mode: "auto", Disabled: true}}
			for _, id := range []string{"member", "disabled", "active", "alone", "failover-member", "failover-disabled", "failover-active"} {
				c.Connections = append(c.Connections, Connection{ID: id, Type: ConnSingBox, Outbound: map[string]any{"type": "direct"}})
			}
			c.Connections[0].Subscription = "off"
			c.Connections[1].Disabled, c.Connections[3].Disabled = true, true
		}, `connections[0] "member": failover selector tag "failover-member" collides with a connection id
  connections[1] "disabled": failover selector tag "failover-disabled" collides with a connection id`)
	})
}

func TestConnectionPolicyValidationIndex(t *testing.T) {
	rows := []Connection{
		{ID: "duplicate", Type: ConnSingBox, Outbound: map[string]any{"type": "direct"}},
		{ID: "other", Type: ConnSingBox, Outbound: map[string]any{"type": "direct"}},
		{ID: "duplicate", Type: ConnSingBox, Outbound: map[string]any{"type": "direct"}},
	}
	c := Config{Connections: rows}
	var diagnostics []string
	index := c.validateConnections(nil, func(format string, args ...any) {
		diagnostics = append(diagnostics, fmt.Sprintf(format, args...))
	})
	assert.Equal(t, []string{`connections[2]: duplicate id "duplicate"`}, diagnostics, "connection diagnostics")
	assert.Len(t, index, 2, "connection index must reference the caller's original elements and keep the last duplicate")
	assert.Same(t, &rows[1], index["other"], "connection index must reference the caller's original elements and keep the last duplicate")
	assert.Same(t, &rows[2], index["duplicate"], "connection index must reference the caller's original elements and keep the last duplicate")
}

// assertPolicyValidation constructs an independent input to detect mutations of nested fields.
func assertPolicyValidation(t *testing.T, setup func(*Config), want string) {
	t.Helper()
	var c, original Config
	c.Defaults()
	original.Defaults()
	setup(&c)
	setup(&original)
	err := c.Validate()
	if want == "" {
		assert.NoError(t, err)
	} else {
		assert.EqualError(t, err, "invalid configuration:\n  "+want)
	}
	assert.Equal(t, original, c, "Validate() changed the caller's interception or connection input")
}

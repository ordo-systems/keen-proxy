package model

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const awgProfile = "# retain this comment\n[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.0.0.2/32\nDNS = 1.1.1.1\nJc = 4\nI1 = <b 0xAbCd><r 12>\n[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nEndpoint = vpn.example:51820\nPersistentKeepalive = 25-35\n"

func TestAmneziaWGRoundtrip(t *testing.T) {
	c, err := Parse([]byte(validYAML))
	require.NoError(t, err)
	c.Connections[0] = Connection{ID: "fi", Type: ConnAmneziaWG, AmneziaWG: awgProfile}
	require.NoError(t, c.Validate())
	raw, err := c.Marshal()
	require.NoError(t, err)
	restored, err := Parse(raw)
	require.NoError(t, err)
	require.Equal(t, awgProfile, restored.Connections[0].AmneziaWG, "YAML changed the profile")
	require.Equal(t, awgProfile, restored.Clone().Connections[0].AmneziaWG, "clone changed the profile")
	body, err := json.Marshal(c)
	require.NoError(t, err)
	var fromJSON Config
	require.NoError(t, json.Unmarshal(body, &fromJSON))
	require.Equal(t, awgProfile, fromJSON.Connections[0].AmneziaWG, "JSON changed the profile")
	require.NoError(t, fromJSON.Validate())
	require.Equal(t, "https://1.1.1.1/dns-query", restored.DNS.Upstreams[0], "profile DNS replaced policy")
}

func TestAmneziaWGValidation(t *testing.T) {
	for name, connection := range map[string]Connection{
		"missing":                       {ID: "fi", Type: ConnAmneziaWG},
		"invalid":                       {ID: "fi", Type: ConnAmneziaWG, AmneziaWG: strings.Replace(awgProfile, "Jc = 4", "Jc = -1", 1)},
		"mixed link":                    {ID: "fi", Type: ConnAmneziaWG, AmneziaWG: awgProfile, Link: "socks5://example.com:1080"},
		"mixed wireguard":               {ID: "fi", Type: ConnAmneziaWG, AmneziaWG: awgProfile, WireGuard: &WireGuard{}},
		"mixed other type":              {ID: "fi", Type: ConnLink, AmneziaWG: awgProfile, Link: "socks5://example.com:1080"},
		"wireguard with profile only":   {ID: "fi", Type: ConnWireGuard, AmneziaWG: awgProfile},
		"amneziawg with wireguard only": {ID: "fi", Type: ConnAmneziaWG, WireGuard: &WireGuard{}},
		"singbox with profile only":     {ID: "fi", Type: ConnSingBox, AmneziaWG: awgProfile},
		"link with profile only":        {ID: "fi", Type: ConnLink, AmneziaWG: awgProfile},
		"trusttunnel with profile only": {ID: "fi", Type: ConnTrustTunnel, AmneziaWG: awgProfile},
	} {
		t.Run(name, func(t *testing.T) {
			c, err := Parse([]byte(validYAML))
			require.NoError(t, err)
			c.Connections[0] = connection
			require.Error(t, c.Validate(), "invalid connection accepted")
			raw, err := c.Marshal()
			require.NoError(t, err)
			_, err = Parse(raw)
			require.Error(t, err, "persisted invalid connection accepted")
		})
	}
}

const detourTestUUID = "11111111-2222-4444-8888-555555555555"

func detourTestConfig() *Config {
	c := &Config{Connections: []Connection{
		{ID: "vless", Type: ConnLink, Link: "vless://" + detourTestUUID + "@203.0.113.10:443?security=tls&sni=edge.example", Detour: "carrier"},
		{ID: "carrier", Type: ConnAmneziaWG, AmneziaWG: strings.Replace(awgProfile, "vpn.example", "198.51.100.10", 1)},
	}}
	c.Defaults()
	return c
}

func detourTestRaw(extra map[string]any) Connection {
	outbound := map[string]any{"type": "vless", "server": "2001:db8::10", "server_port": 443, "uuid": detourTestUUID}
	for k, v := range extra {
		outbound[k] = v
	}
	return Connection{ID: "vless", Type: ConnSingBox, Outbound: outbound, Detour: "carrier"}
}

func TestConnectionDetourRoundtrip(t *testing.T) {
	c := detourTestConfig()
	require.NoError(t, c.Validate(), "IPv4 VLESS link")
	c.Connections[0] = detourTestRaw(map[string]any{"tls": map[string]any{
		"enabled": true, "server_name": "edge.example", "ech": map[string]any{"enabled": false},
	}})
	c.Connections[0].Fallback = TargetDirect
	c.Connections[1].AmneziaWG = strings.Replace(awgProfile, "vpn.example", "[2001:db8::20]", 1)
	c.Connections[1].Disabled = true
	c.Connections[1].Fallback = TargetDirect
	raw, err := c.Marshal()
	require.NoError(t, err)
	restored, err := Parse(raw)
	require.NoError(t, err)
	body, err := json.Marshal(restored.Clone())
	require.NoError(t, err)
	var fromJSON Config
	require.NoError(t, json.Unmarshal(body, &fromJSON))
	require.NoError(t, fromJSON.Validate())
	require.Equal(t, "carrier", fromJSON.Connections[0].Detour, "typed detour did not roundtrip")
	require.Equal(t, TargetDirect, fromJSON.Connections[0].Fallback, "separate fallback did not roundtrip")
	require.True(t, fromJSON.Connections[1].Disabled, "activation state did not roundtrip")
	require.Equal(t, TargetDirect, fromJSON.Connections[1].Fallback, "carrier fallback did not roundtrip")
	require.Equal(t, 1, strings.Count(string(raw), "detour:"), "YAML detour count")
	require.Equal(t, 1, strings.Count(string(body), `"detour"`), "JSON detour count")
}

func TestConnectionDetourValidation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Config)
		want   string
	}{
		{"exact ID", func(c *Config) { c.Connections[0].Detour = "Carrier" }, "unknown connection"},
		{"self", func(c *Config) { c.Connections[0].Detour = "vless" }, "cannot target the connection itself"},
		{"direct", func(c *Config) { c.Connections[0].Detour = TargetDirect }, `cannot target "direct"`},
		{"block", func(c *Config) { c.Connections[0].Detour = TargetBlock }, `cannot target "block"`},
		{"raw tunnel carrier", func(c *Config) {
			c.Connections[1] = Connection{ID: "carrier", Type: ConnSingBox, Endpoint: map[string]any{"type": "wireguard"}}
		}, "must be a standalone WireGuard or AmneziaWG"},
		{"subscription carrier", func(c *Config) {
			c.Subscriptions = []Subscription{{ID: "feed", URL: "https://example.com/profiles", Mode: SubscriptionAuto}}
			c.Connections[1].Subscription = "feed"
		}, "must be a standalone WireGuard or AmneziaWG"},
		{"carrier has detour", func(c *Config) { c.Connections[1].Detour = "vless" }, "must not have a detour of its own"},
		{"carrier hostname", func(c *Config) { c.Connections[1].AmneziaWG = awgProfile }, "carrier peer Endpoint must be an IP literal"},
		{"link hostname", func(c *Config) {
			c.Connections[0].Link = strings.Replace(c.Connections[0].Link, "203.0.113.10", "edge.example", 1)
		}, "VLESS server must be an IP literal"},
		{"raw scoped address", func(c *Config) {
			c.Connections[0] = detourTestRaw(map[string]any{"server": "fe80::1%br0"})
		}, "VLESS server must be an IP literal"},
		{"non VLESS link", func(c *Config) { c.Connections[0].Link = "socks5://203.0.113.2:1080" }, "only standalone WireGuard, AmneziaWG"},
		{"raw endpoint source", func(c *Config) {
			c.Connections[0] = Connection{ID: "vless", Type: ConnSingBox, Detour: "carrier", Endpoint: map[string]any{"type": "wireguard"}}
		}, "only standalone WireGuard, AmneziaWG"},
		{"subscription VLESS", func(c *Config) {
			c.Subscriptions = []Subscription{{ID: "feed", URL: "https://example.com/profiles", Mode: SubscriptionAuto}}
			c.Connections[0].Subscription = "feed"
		}, "only standalone WireGuard, AmneziaWG"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := detourTestConfig()
			tc.change(c)
			err := c.Validate()
			require.ErrorContains(t, err, ": detour:", "expected detour error %q", tc.want)
			require.ErrorContains(t, err, tc.want, "expected detour error %q", tc.want)
		})
	}
}

func TestConnectionDetourRejectsRawDialOptions(t *testing.T) {
	for _, tc := range []struct {
		name  string
		extra map[string]any
		want  string
	}{
		{"empty detour", map[string]any{"detour": ""}, "outbound.detour"},
		{"noncanonical detour", map[string]any{"DeToUr": nil}, "outbound.detour"},
		{"bind interface", map[string]any{"bind_interface": "eth0"}, "bind_interface"},
		{"network fallback", map[string]any{"fallback_network_type": "wifi"}, "fallback_network_type"},
		{"domain resolver", map[string]any{"DOMAIN_RESOLVER": "local"}, "DOMAIN_RESOLVER"},
		{"TLS spoof", map[string]any{"tls": map[string]any{"enabled": true, "spoof": "decoy.example"}}, "tls.spoof"},
		{"TLS kernel", map[string]any{"tls": map[string]any{"enabled": true, "kernel_tx": true}}, "tls.kernel_tx"},
		{"dynamic ECH", map[string]any{"tls": map[string]any{"enabled": true, "ECH": map[string]any{"Enabled": true}}}, "tls.ech"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := detourTestConfig()
			c.Connections[0] = detourTestRaw(tc.extra)
			err := c.Validate()
			require.ErrorContains(t, err, ": detour:", "expected detour error for %s", tc.want)
			require.ErrorContains(t, err, tc.want, "expected detour error for %s", tc.want)
		})
	}
}

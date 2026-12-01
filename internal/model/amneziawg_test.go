package model

import (
	"encoding/json"
	"strings"
	"testing"
)

const awgProfile = "# retain this comment\n[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.0.0.2/32\nDNS = 1.1.1.1\nJc = 4\nI1 = <b 0xAbCd><r 12>\n[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nEndpoint = vpn.example:51820\nPersistentKeepalive = 25-35\n"

func TestAmneziaWGRoundtrip(t *testing.T) {
	c, err := Parse([]byte(validYAML))
	if err != nil {
		t.Fatal(err)
	}
	c.Connections[0] = Connection{ID: "fi", Type: ConnAmneziaWG, AmneziaWG: awgProfile}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	raw, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if restored.Connections[0].AmneziaWG != awgProfile || restored.Clone().Connections[0].AmneziaWG != awgProfile {
		t.Fatal("YAML or clone changed the profile")
	}
	body, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var fromJSON Config
	if err := json.Unmarshal(body, &fromJSON); err != nil {
		t.Fatal(err)
	}
	if fromJSON.Connections[0].AmneziaWG != awgProfile {
		t.Fatal("JSON changed the profile")
	}
	if err := fromJSON.Validate(); err != nil {
		t.Fatal(err)
	}
	if restored.DNS.Upstreams[0] != "https://1.1.1.1/dns-query" {
		t.Fatal("profile DNS replaced policy")
	}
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
			if err != nil {
				t.Fatal(err)
			}
			c.Connections[0] = connection
			if err := c.Validate(); err == nil {
				t.Fatal("invalid connection accepted")
			}
			raw, err := c.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Parse(raw); err == nil {
				t.Fatal("persisted invalid connection accepted")
			}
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
	if err := c.Validate(); err != nil {
		t.Fatalf("IPv4 VLESS link: %v", err)
	}
	c.Connections[0] = detourTestRaw(map[string]any{"tls": map[string]any{
		"enabled": true, "server_name": "edge.example", "ech": map[string]any{"enabled": false},
	}})
	c.Connections[0].Fallback = TargetDirect
	c.Connections[1].AmneziaWG = strings.Replace(awgProfile, "vpn.example", "[2001:db8::20]", 1)
	c.Connections[1].Disabled = true
	c.Connections[1].Fallback = TargetDirect
	raw, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(restored.Clone())
	if err != nil {
		t.Fatal(err)
	}
	var fromJSON Config
	if err := json.Unmarshal(body, &fromJSON); err != nil {
		t.Fatal(err)
	}
	if err := fromJSON.Validate(); err != nil {
		t.Fatal(err)
	}
	if fromJSON.Connections[0].Detour != "carrier" || fromJSON.Connections[0].Fallback != TargetDirect ||
		!fromJSON.Connections[1].Disabled || fromJSON.Connections[1].Fallback != TargetDirect ||
		strings.Count(string(raw), "detour:") != 1 || strings.Count(string(body), `"detour"`) != 1 {
		t.Fatal("typed detour or separate fallback/activation state did not roundtrip")
	}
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
			if err := c.Validate(); err == nil || !strings.Contains(err.Error(), ": detour:") || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected detour error %q, got %v", tc.want, err)
			}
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
			if err := c.Validate(); err == nil || !strings.Contains(err.Error(), ": detour:") || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected detour error for %s, got %v", tc.want, err)
			}
		})
	}
}

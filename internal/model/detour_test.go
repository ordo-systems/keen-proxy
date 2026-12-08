package model

import (
	"strings"
	"testing"
)

const (
	detourWGPrivateKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	detourWGPublicKey  = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
)

func detourWGConnection(id, endpoint, detour string) Connection {
	return Connection{
		ID: id, Type: ConnWireGuard, Detour: detour,
		WireGuard: &WireGuard{
			PrivateKey: detourWGPrivateKey,
			Address:    []string{"10.13.13.2/32"},
			Peer:       WGPeer{Endpoint: endpoint, PublicKey: detourWGPublicKey},
		},
	}
}

func detourAWGConnection(id, endpoint, detour, interfaceExtra string) Connection {
	profile := strings.Replace(awgProfile, "vpn.example", endpoint, 1)
	if interfaceExtra != "" {
		profile = strings.Replace(profile, "[Peer]", interfaceExtra+"\n[Peer]", 1)
	}
	return Connection{ID: id, Type: ConnAmneziaWG, AmneziaWG: profile, Detour: detour}
}

func validateDetourPair(source, carrier Connection) error {
	c := &Config{Connections: []Connection{source, carrier}}
	c.Defaults()
	return c.Validate()
}

// The six supported pairs: each source kind through each native carrier kind.
func TestDetourSupportedPairs(t *testing.T) {
	carriers := map[string]func() Connection{
		"wireguard": func() Connection { return detourWGConnection("carrier", "198.51.100.20:51820", "") },
		"amneziawg": func() Connection { return detourAWGConnection("carrier", "198.51.100.20", "", "") },
	}
	sources := map[string]func() Connection{
		"wireguard": func() Connection { return detourWGConnection("edge", "203.0.113.10:443", "carrier") },
		"amneziawg": func() Connection { return detourAWGConnection("edge", "203.0.113.10", "carrier", "") },
		"vless link": func() Connection {
			return Connection{ID: "edge", Type: ConnLink, Detour: "carrier",
				Link: "vless://" + detourTestUUID + "@203.0.113.10:443?security=tls&sni=edge.example"}
		},
		"vless raw": func() Connection { return detourTestRaw(nil) },
	}
	for carrierName, newCarrier := range carriers {
		for sourceName, newSource := range sources {
			t.Run(sourceName+" via "+carrierName, func(t *testing.T) {
				if err := validateDetourPair(newSource(), newCarrier()); err != nil {
					t.Fatalf("%s via %s must validate: %v", sourceName, carrierName, err)
				}
			})
		}
	}
}

func TestDetourSourcePeerMustBeLiteral(t *testing.T) {
	carrier := detourAWGConnection("carrier", "198.51.100.20", "", "")
	for _, tc := range []struct {
		name   string
		source Connection
		want   string
	}{
		{"wireguard hostname", detourWGConnection("edge", "edge.example:443", "carrier"), "WireGuard peer Endpoint must be an IP literal"},
		{"wireguard scoped address", detourWGConnection("edge", "[fe80::1%br0]:443", "carrier"), "WireGuard peer Endpoint must be an IP literal"},
		{"disabled wireguard hostname", func() Connection {
			c := detourWGConnection("edge", "edge.example:443", "carrier")
			c.Disabled = true
			return c
		}(), "WireGuard peer Endpoint must be an IP literal"},
		{"amneziawg hostname", detourAWGConnection("edge", "vpn.example", "carrier", ""), "AmneziaWG peer Endpoint must be an IP literal"},
		{"amneziawg fixed listen port", detourAWGConnection("edge", "203.0.113.10", "carrier", "ListenPort = 51820"), "AmneziaWG ListenPort must be zero"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateDetourPair(tc.source, carrier)
			if err == nil || !strings.Contains(err.Error(), ": detour:") || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected detour error %q, got %v", tc.want, err)
			}
		})
	}
	// An explicit zero port is the supported spelling for a detoured profile.
	zero := detourAWGConnection("edge", "203.0.113.10", "carrier", "ListenPort = 0")
	if err := validateDetourPair(zero, carrier); err != nil {
		t.Fatalf("zero ListenPort must validate: %v", err)
	}
}

func TestDetourWireGuardPeerRequiresPort(t *testing.T) {
	for _, invalid := range []string{"198.51.100.20:abc", "198.51.100.20:0", "[2001:db8::1]:65536"} {
		for _, pair := range [][2]Connection{
			{detourWGConnection("edge", invalid, "carrier"), detourWGConnection("carrier", "198.51.100.20:51820", "")},
			{detourWGConnection("edge", "203.0.113.10:51820", "carrier"), detourWGConnection("carrier", invalid, "")},
		} {
			if err := validateDetourPair(pair[0], pair[1]); err == nil || !strings.Contains(err.Error(), "port from 1 to 65535") {
				t.Fatalf("invalid peer %q was not rejected by detour validation: %v", invalid, err)
			}
		}
	}
}

func TestDetourSourceRestrictionsRetainLegacy(t *testing.T) {
	carrier := detourWGConnection("carrier", "198.51.100.20:51820", "")
	for _, tc := range []struct {
		name   string
		source Connection
		want   string
	}{
		{"non VLESS link", Connection{ID: "edge", Type: ConnLink, Detour: "carrier", Link: "socks5://203.0.113.10:1080"}, "only standalone WireGuard, AmneziaWG"},
		{"raw endpoint", Connection{ID: "edge", Type: ConnSingBox, Detour: "carrier", Endpoint: map[string]any{"type": "wireguard"}}, "only standalone WireGuard, AmneziaWG"},
		{"raw VLESS with own detour", detourTestRaw(map[string]any{"detour": "other"}), "conflicts with outbound.detour"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateDetourPair(tc.source, carrier)
			if err == nil || !strings.Contains(err.Error(), ": detour:") || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected detour error %q, got %v", tc.want, err)
			}
		})
	}
	c := &Config{Subscriptions: []Subscription{{ID: "feed", URL: "https://example.com/profiles", Mode: SubscriptionAuto}},
		Connections: []Connection{
			{ID: "edge", Type: ConnLink, Detour: "carrier", Subscription: "feed",
				Link: "vless://" + detourTestUUID + "@203.0.113.10:443?security=tls"},
			carrier,
		}}
	c.Defaults()
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "only standalone WireGuard, AmneziaWG") {
		t.Fatalf("subscription source must be rejected: %v", err)
	}
}

// A raw sing-box outbound keeps its own detour field when the connection has no
// typed edge; legacy profiles must survive unchanged.
func TestDetourLegacyRawEmbeddedReference(t *testing.T) {
	c := &Config{Connections: []Connection{
		{ID: "raw", Type: ConnSingBox, Outbound: map[string]any{
			"type": "vless", "server": "198.51.100.5", "server_port": 443,
			"uuid": detourTestUUID, "detour": "carrier",
		}},
		detourWGConnection("carrier", "198.51.100.20:51820", ""),
	}}
	c.Defaults()
	if err := c.Validate(); err != nil {
		t.Fatalf("legacy raw detour reference must validate: %v", err)
	}
	if got := c.Connections[0].Outbound["detour"]; got != "carrier" {
		t.Fatalf("legacy raw detour reference changed: %v", got)
	}
}

func TestDetourCarrierRestrictions(t *testing.T) {
	source := Connection{ID: "edge", Type: ConnLink, Detour: "carrier",
		Link: "vless://" + detourTestUUID + "@203.0.113.10:443?security=tls"}
	subscription := Subscription{ID: "feed", URL: "https://example.com/profiles", Mode: SubscriptionAuto}
	for _, tc := range []struct {
		name    string
		carrier Connection
		subs    []Subscription
		want    string
	}{
		{"raw endpoint", Connection{ID: "carrier", Type: ConnSingBox, Endpoint: map[string]any{"type": "wireguard"}}, nil, "must be a standalone WireGuard or AmneziaWG"},
		{"link", Connection{ID: "carrier", Type: ConnLink, Link: "socks5://198.51.100.20:1080"}, nil, "must be a standalone WireGuard or AmneziaWG"},
		{"subscription member", Connection{ID: "carrier", Type: ConnAmneziaWG, Subscription: "feed",
			AmneziaWG: strings.Replace(awgProfile, "vpn.example", "198.51.100.20", 1)}, []Subscription{subscription}, "must be a standalone WireGuard or AmneziaWG"},
		{"wireguard hostname", detourWGConnection("carrier", "vpn.example:51820", ""), nil, "carrier peer Endpoint must be an IP literal"},
		{"wireguard scoped address", detourWGConnection("carrier", "[fe80::1%br0]:51820", ""), nil, "carrier peer Endpoint must be an IP literal"},
		{"amneziawg hostname", detourAWGConnection("carrier", "vpn.example", "", ""), nil, "carrier peer Endpoint must be an IP literal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Config{Subscriptions: tc.subs, Connections: []Connection{source, tc.carrier}}
			c.Defaults()
			err := c.Validate()
			if err == nil || !strings.Contains(err.Error(), ": detour:") || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected detour error %q, got %v", tc.want, err)
			}
		})
	}
}

// The carrier is validated even while disabled, and a disabled carrier with its
// own fallback stays usable as a carrier: the child never follows that fallback.
func TestDetourDisabledCarrierStillRequiresLiteralPeer(t *testing.T) {
	carrier := detourAWGConnection("carrier", "vpn.example", "", "")
	carrier.Disabled = true
	carrier.Fallback = TargetDirect
	source := detourWGConnection("edge", "203.0.113.10:443", "carrier")
	c := &Config{Connections: []Connection{source, carrier}}
	c.Defaults()
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "carrier peer Endpoint must be an IP literal") {
		t.Fatalf("disabled carrier must still be checked: %v", err)
	}
	c.Connections[1].AmneziaWG = strings.Replace(awgProfile, "vpn.example", "198.51.100.20", 1)
	if err := c.Validate(); err != nil {
		t.Fatalf("disabled carrier with a fallback must validate: %v", err)
	}
}

// Exactly one typed edge per path: A via B via C is rejected even when the
// middle connection is disabled. Fan-in to one carrier remains valid.
func TestDetourRejectsTwoHopsEvenDisabled(t *testing.T) {
	edge := Connection{ID: "edge", Type: ConnLink, Detour: "middle",
		Link: "vless://" + detourTestUUID + "@203.0.113.10:443?security=tls"}
	c := &Config{Connections: []Connection{
		edge,
		detourAWGConnection("middle", "198.51.100.20", "outer", ""),
		detourWGConnection("outer", "192.0.2.20:51820", ""),
	}}
	c.Connections[1].Disabled = true
	c.Defaults()
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "must not have a detour of its own") {
		t.Fatalf("two-hop detour must be rejected: %v", err)
	}
}

func TestDetourFanInAndCarrierListenPort(t *testing.T) {
	// A fixed carrier ListenPort is outside the detoured endpoint and remains
	// allowed; only the nested/source AmneziaWG profile must not listen.
	carrier := detourAWGConnection("carrier", "198.51.100.20", "", "ListenPort = 51820")
	carrier.Disabled = true
	carrier.Fallback = TargetDirect
	first := detourWGConnection("first", "203.0.113.10:443", "carrier")
	second := detourAWGConnection("second", "203.0.113.11", "carrier", "")
	c := &Config{Connections: []Connection{first, second, carrier}}
	c.Defaults()
	if err := c.Validate(); err != nil {
		t.Fatalf("fan-in through a disabled carrier with a listen port must validate: %v", err)
	}
}

func testRouterCarrier() Connection {
	return Connection{ID: "carrier", Type: ConnSingBox, Outbound: map[string]any{
		"type": "direct", "bind_interface": "wg-router",
	}}
}

func TestRouterCarrierRequiresExactStandaloneOutbound(t *testing.T) {
	source := detourWGConnection("edge", "10.44.0.1:51820", "carrier")
	if err := validateDetourPair(source, testRouterCarrier()); err != nil {
		t.Fatalf("standalone interface with a private peer rejected: %v", err)
	}
	for _, tc := range []struct {
		name   string
		change func(*Connection)
	}{
		{"unbound", func(c *Connection) { delete(c.Outbound, "bind_interface") }},
		{"blank", func(c *Connection) { c.Outbound["bind_interface"] = " " }},
		{"non-string", func(c *Connection) { c.Outbound["bind_interface"] = 42 }},
		{"truncated name", func(c *Connection) { c.Outbound["bind_interface"] = "wg-router12345678" }},
		{"embedded NUL", func(c *Connection) { c.Outbound["bind_interface"] = "wg-router\x00another" }},
		{"extra option", func(c *Connection) { c.Outbound["routing_mark"] = 42 }},
		{"raw detour", func(c *Connection) { c.Outbound["detour"] = TargetDirect }},
		{"endpoint", func(c *Connection) { c.Endpoint, c.Outbound = c.Outbound, nil }},
		{"subscription", func(c *Connection) { c.Subscription = "feed" }},
		{"nested", func(c *Connection) { c.Detour = "another" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			carrier := testRouterCarrier()
			tc.change(&carrier)
			if err := validateDetourPair(source, carrier); err == nil || !strings.Contains(err.Error(), ": detour:") {
				t.Fatalf("expected a detour validation error, got %v", err)
			}
		})
	}
}

func TestRouterCarrierRejectsUnboundPeerPaths(t *testing.T) {
	for _, tc := range []struct {
		name, address string
	}{
		{"hostname", "edge.example"},
		{"IPv4 loopback", "127.0.0.1"},
		{"IPv6 loopback", "::1"},
		{"mapped loopback", "::ffff:127.0.0.1"},
		{"multicast", "224.0.0.1"},
		{"scoped address", "fe80::1%wg-router"},
		{"unspecified", "::"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := detourTestRaw(map[string]any{"server": tc.address})
			if err := validateDetourPair(source, testRouterCarrier()); err == nil || !strings.Contains(err.Error(), "non-virtual IP literal") {
				t.Fatalf("server %q must be rejected, got %v", tc.address, err)
			}
		})
	}
	for _, tc := range []struct {
		name   string
		source Connection
		want   string
	}{
		{"WireGuard hostname", detourWGConnection("edge", "edge.example:443", "carrier"), "non-virtual IP literal"},
		{"WireGuard port", detourWGConnection("edge", "203.0.113.10:0", "carrier"), "port from 1 to 65535"},
		{"AmneziaWG hostname", detourAWGConnection("edge", "vpn.example", "carrier", ""), "non-virtual IP literal"},
		{"raw endpoint", Connection{ID: "edge", Type: ConnSingBox, Detour: "carrier", Endpoint: map[string]any{"type": "wireguard"}}, "standalone"},
		{"arbitrary outbound", detourTestRaw(map[string]any{"type": "selector"}), "standalone"},
		{"bind interface", detourTestRaw(map[string]any{"bind_interface": "another"}), "bind_interface"},
		{"source address", detourTestRaw(map[string]any{"inet6_bind_address": "2001:db8::1"}), "inet6_bind_address"},
		{"existing detour", detourTestRaw(map[string]any{"detour": TargetDirect}), "conflicts with outbound.detour"},
		{"multipath", detourTestRaw(map[string]any{"tcp_multi_path": true}), "tcp_multi_path"},
		{"DNS resolver", detourTestRaw(map[string]any{"domain_resolver": "local"}), "domain_resolver"},
		{"alternate server spelling", detourTestRaw(map[string]any{"\u017ferver": "127.0.0.1"}), "canonical name"},
		{"TLS ECH", detourTestRaw(map[string]any{"tls": map[string]any{"ECH": map[string]any{"Enabled": true}}}), "enabled outbound.tls.ech"},
		{"Hysteria2 discovery", detourTestRaw(map[string]any{"type": "hysteria2", "realm": map[string]any{}}), "realm"},
		{"Shadowsocks plugin", detourTestRaw(map[string]any{"type": "shadowsocks", "plugin": "v2ray-plugin"}), "plugin"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A disabled carrier must not make an unsafe source valid for re-enabling.
			carrier := testRouterCarrier()
			carrier.Disabled = true
			err := validateDetourPair(tc.source, carrier)
			if err == nil || !strings.Contains(err.Error(), ": detour:") || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected detour error %q, got %v", tc.want, err)
			}
		})
	}
}

func TestRouterCarrierSOCKSPinsEveryDial(t *testing.T) {
	carrier := testRouterCarrier()
	link := Connection{ID: "socks", Type: ConnLink, Detour: carrier.ID, Link: "socks5://203.0.113.10:1080"}
	if err := validateDetourPair(link, carrier); err == nil || !strings.Contains(err.Error(), "SOCKS5 requires udp_over_tcp") {
		t.Fatalf("plain SOCKS5 link can negotiate its own UDP relay: %v", err)
	}
	for _, tc := range []struct {
		name   string
		fields map[string]any
		valid  bool
	}{
		{"default SOCKS5", nil, false},
		{"TCP capability alone", map[string]any{"network": "tcp"}, false},
		{"disabled UoT", map[string]any{"udp_over_tcp": false}, false},
		{"ambiguous UoT", map[string]any{"udp_over_tcp": map[string]any{"enabled": true, "Enabled": false}}, false},
		{"SOCKS4", map[string]any{"version": "4"}, true},
		{"SOCKS4a", map[string]any{"version": "4a"}, true},
		{"SOCKS5 with UoT", map[string]any{"version": "5", "udp_over_tcp": true}, true},
		{"default with versioned UoT", map[string]any{"udp_over_tcp": map[string]any{"enabled": true, "version": 2}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := Connection{ID: "socks", Type: ConnSingBox, Detour: carrier.ID, Outbound: map[string]any{
				"type": "socks", "server": "203.0.113.10", "server_port": 1080,
			}}
			for field, value := range tc.fields {
				source.Outbound[field] = value
			}
			err := validateDetourPair(source, carrier)
			if tc.valid && err != nil {
				t.Fatalf("pinned SOCKS transport rejected: %v", err)
			}
			if !tc.valid && (err == nil || !strings.Contains(err.Error(), "SOCKS5 requires udp_over_tcp")) {
				t.Fatalf("native SOCKS5 relay must not be configurable: %v", err)
			}
		})
	}
}

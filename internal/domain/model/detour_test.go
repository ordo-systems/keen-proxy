package model

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	detourWGPrivateKey = "cHJpdmF0ZQ=="
	detourWGPublicKey  = "cHVibGlj"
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
				require.NoError(t, validateDetourPair(newSource(), newCarrier()), "%s via %s must validate", sourceName, carrierName)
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
			require.ErrorContains(t, err, ": detour:", "expected detour error %q", tc.want)
			require.ErrorContains(t, err, tc.want, "expected detour error %q", tc.want)
		})
	}
	// An explicit zero port is the supported spelling for a detoured profile.
	zero := detourAWGConnection("edge", "203.0.113.10", "carrier", "ListenPort = 0")
	require.NoError(t, validateDetourPair(zero, carrier), "zero ListenPort must validate")
}

func TestDetourWireGuardPeerRequiresPort(t *testing.T) {
	for _, invalid := range []string{"198.51.100.20:abc", "198.51.100.20:0", "[2001:db8::1]:65536"} {
		for _, pair := range [][2]Connection{
			{detourWGConnection("edge", invalid, "carrier"), detourWGConnection("carrier", "198.51.100.20:51820", "")},
			{detourWGConnection("edge", "203.0.113.10:51820", "carrier"), detourWGConnection("carrier", invalid, "")},
		} {
			require.ErrorContains(t, validateDetourPair(pair[0], pair[1]), "port from 1 to 65535", "invalid peer %q was not rejected by detour validation", invalid)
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
			require.ErrorContains(t, err, ": detour:", "expected detour error %q", tc.want)
			require.ErrorContains(t, err, tc.want, "expected detour error %q", tc.want)
		})
	}
	c := &Config{Subscriptions: []Subscription{{ID: "feed", URL: "https://example.com/profiles", Mode: SubscriptionAuto}},
		Connections: []Connection{
			{ID: "edge", Type: ConnLink, Detour: "carrier", Subscription: "feed",
				Link: "vless://" + detourTestUUID + "@203.0.113.10:443?security=tls"},
			carrier,
		}}
	c.Defaults()
	require.ErrorContains(t, c.Validate(), "only standalone WireGuard, AmneziaWG", "subscription source must be rejected")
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
	require.NoError(t, c.Validate(), "legacy raw detour reference must validate")
	require.Equal(t, "carrier", c.Connections[0].Outbound["detour"], "legacy raw detour reference changed")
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
			require.ErrorContains(t, err, ": detour:", "expected detour error %q", tc.want)
			require.ErrorContains(t, err, tc.want, "expected detour error %q", tc.want)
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
	require.ErrorContains(t, c.Validate(), "carrier peer Endpoint must be an IP literal", "disabled carrier must still be checked")
	c.Connections[1].AmneziaWG = strings.Replace(awgProfile, "vpn.example", "198.51.100.20", 1)
	require.NoError(t, c.Validate(), "disabled carrier with a fallback must validate")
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
	require.ErrorContains(t, c.Validate(), "must not have a detour of its own", "two-hop detour must be rejected")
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
	require.NoError(t, c.Validate(), "fan-in through a disabled carrier with a listen port must validate")
}

func testRouterCarrier() Connection {
	return Connection{ID: "carrier", Type: ConnSingBox, Outbound: map[string]any{
		"type": "direct", "bind_interface": "wg-router",
	}}
}

func TestRouterCarrierRequiresExactStandaloneOutbound(t *testing.T) {
	source := detourWGConnection("edge", "10.44.0.1:51820", "carrier")
	require.NoError(t, validateDetourPair(source, testRouterCarrier()), "standalone interface with a private peer rejected")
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
			require.ErrorContains(t, validateDetourPair(source, carrier), ": detour:", "expected a detour validation error")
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
			require.ErrorContains(t, validateDetourPair(source, testRouterCarrier()), "non-virtual IP literal", "server %q must be rejected", tc.address)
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
			require.ErrorContains(t, err, ": detour:", "expected detour error %q", tc.want)
			require.ErrorContains(t, err, tc.want, "expected detour error %q", tc.want)
		})
	}
}

func TestRouterCarrierSOCKSPinsEveryDial(t *testing.T) {
	carrier := testRouterCarrier()
	link := Connection{ID: "socks", Type: ConnLink, Detour: carrier.ID, Link: "socks5://203.0.113.10:1080"}
	require.ErrorContains(t, validateDetourPair(link, carrier), "SOCKS5 requires udp_over_tcp", "plain SOCKS5 link can negotiate its own UDP relay")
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
			if tc.valid {
				require.NoError(t, err, "pinned SOCKS transport rejected")
			} else {
				require.ErrorContains(t, err, "SOCKS5 requires udp_over_tcp", "native SOCKS5 relay must not be configurable")
			}
		})
	}
}

func TestTypedDetourReferencePrefersFirstDiagnostic(t *testing.T) {
	const where = `connections[0] "edge"`
	const standalone = `: detour: "carrier" must be a standalone WireGuard or AmneziaWG connection or a standalone router-interface connection`
	const reserved = `; use a standalone WireGuard, AmneziaWG, or router-interface connection`
	for _, tt := range []struct {
		name, detour string
		carrier      *Connection
		router       bool
		want         string
	}{
		{name: "absent"},
		{name: "self_before_lookup", detour: "edge", want: `: detour: cannot target the connection itself`},
		{name: "direct_before_lookup", detour: "direct", want: `: detour: cannot target "direct"` + reserved},
		{name: "block_before_lookup", detour: "block", want: `: detour: cannot target "block"` + reserved},
		{name: "unknown", detour: "missing", want: `: detour: unknown connection "missing"`},
		{name: "subscription_before_second_hop", detour: "carrier", carrier: &Connection{Type: ConnSingBox, Subscription: "feed", Detour: "another"}, want: standalone},
		{name: "disabled_second_hop_before_kind", detour: "carrier", carrier: &Connection{Type: ConnSingBox, Disabled: true, Detour: "another"},
			want: `: detour: "carrier" must not have a detour of its own; only one typed detour per path is supported`},
		{name: "unsupported_kind", detour: "carrier", carrier: &Connection{Type: ConnSingBox}, want: standalone},
		{name: "wireguard_kind", detour: "carrier", carrier: &Connection{Type: ConnWireGuard}},
		{name: "amneziawg_kind", detour: "carrier", carrier: &Connection{Type: ConnAmneziaWG}},
		{name: "classified_router_carrier", detour: "carrier", carrier: &Connection{Type: ConnSingBox}, router: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			source := Connection{ID: "edge", Detour: tt.detour}
			var got, want []string
			if tt.want != "" {
				want = []string{where + tt.want}
			}
			validateDetourReference(where, &source, tt.carrier, tt.router, func(format string, args ...any) {
				got = append(got, fmt.Sprintf(format, args...))
			})
			assert.Equal(t, want, got, "detour diagnostics")
		})
	}
}

func TestDetourSourceDiagnosticsPreserveDispatchOrder(t *testing.T) {
	const wireGuardPeer = "WireGuard peer Endpoint must be "
	const awgPeer = "AmneziaWG peer Endpoint must be "
	const portRange = " with a port from 1 to 65535"
	const nativeKinds = "only standalone WireGuard, AmneziaWG, VLESS links or raw VLESS outbounds are supported"
	const routerKinds = "use a standalone WireGuard or AmneziaWG connection, or a supported client link or outbound"
	badWG := detourWGConnection("edge", "edge.example:443", "carrier")
	badAWG := detourAWGConnection("edge", "vpn.example", "carrier", "ListenPort = 12345")
	fixedAWG := detourAWGConnection("edge", "203.0.113.10", "carrier", "ListenPort = 12345")
	raw := detourTestRaw(map[string]any{"server": "edge.example", "tls": true})
	unsupported := detourTestRaw(map[string]any{"type": "selector", "server": "edge.example", "tls": true})
	raw.ID, unsupported.ID = "edge", "edge"
	badLink := Connection{ID: "edge", Type: ConnLink, Detour: "carrier", Link: malformedQueryLink}
	member := raw
	member.Subscription = "feed"
	unknown := Connection{ID: "edge", Type: "fixture-unknown", Detour: "carrier"}
	missingAWG := Connection{ID: "edge", Type: ConnAmneziaWG, Detour: "carrier"}
	for _, tc := range []struct {
		name   string
		source Connection
		router bool
		want   []string
	}{
		{"native WireGuard", badWG, false, []string{wireGuardPeer + "an IP literal" + portRange}},
		{"router WireGuard", badWG, true, []string{wireGuardPeer + "a non-virtual IP literal" + portRange}},
		{"native AmneziaWG", badAWG, false, []string{awgPeer + "an IP literal", "AmneziaWG ListenPort must be zero for a detoured tunnel"}},
		{"router AmneziaWG", badAWG, true, []string{awgPeer + "a non-virtual IP literal"}},
		{"router AmneziaWG fixed port", fixedAWG, true, nil},
		{"native VLESS server before TLS", raw, false, []string{"VLESS server must be an IP literal", "outbound.tls must be an object"}},
		{"router outbound server before TLS", raw, true, []string{"server must be a non-virtual IP literal", "outbound.tls must be an object"}},
		{"native unsupported before outbound checks", unsupported, false, []string{nativeKinds}},
		{"router unsupported before outbound checks", unsupported, true, []string{routerKinds}},
		{"native subscription before outbound checks", member, false, []string{nativeKinds}},
		{"router subscription before outbound checks", member, true, []string{routerKinds}},
		{"native saved rejected link", badLink, false, nil},
		{"router saved rejected link", badLink, true, nil},
		{"router missing AmneziaWG", missingAWG, true, []string{"missing amneziawg profile"}},
		{"native unknown connection type", unknown, false, []string{`unknown type "fixture-unknown" (wireguard, amneziawg, link, singbox)`, nativeKinds}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			carrier := detourWGConnection("carrier", "198.51.100.20:51820", "")
			if tc.router {
				carrier = testRouterCarrier()
			}
			cfg := &Config{
				Subscriptions: []Subscription{{ID: "feed", URL: "https://feed.example/profiles"}},
				Connections:   []Connection{tc.source, carrier},
			}
			cfg.Defaults()
			err := cfg.Validate()
			if len(tc.want) == 0 {
				require.NoError(t, err)
				return
			}
			lines := []string{"invalid configuration:"}
			for _, diagnostic := range tc.want {
				prefix := `  connection "edge": `
				if !strings.HasPrefix(diagnostic, "unknown type") && diagnostic != "missing amneziawg profile" {
					prefix += "detour: "
				}
				lines = append(lines, prefix+diagnostic)
			}
			want := strings.Join(lines, "\n")
			require.EqualError(t, err, want)
		})
	}
}

func TestDetourSourceRouterAllowsEverySupportedOutboundKind(t *testing.T) {
	for _, kind := range []string{"vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "anytls", "socks", "trusttunnel"} {
		t.Run(kind, func(t *testing.T) {
			source := Connection{ID: "edge", Type: ConnSingBox, Detour: "carrier", Outbound: map[string]any{
				"type": kind, "server": "203.0.113.10", "server_port": 443,
			}}
			if kind == "socks" {
				source.Outbound["udp_over_tcp"] = true
			}
			require.NoError(t, validateDetourPair(source, testRouterCarrier()), "supported source was rejected")
		})
	}
}

func TestDetourTLSValidationPreservesRawOutbound(t *testing.T) {
	const prefix = `connection "edge": detour: `
	const engine = "outbound.tls.engine must use Go TLS"
	const ech = "enabled outbound.tls.ech is not supported"
	for _, tc := range []struct {
		name string
		tls  any
		want []string
	}{
		{name: "absent"},
		{name: "not_an_object", tls: true, want: []string{"outbound.tls must be an object"}},
		{name: "default_engine", tls: map[string]any{"server_name": "edge.example"}},
		{name: "null_engine", tls: map[string]any{"engine": nil}},
		{name: "empty_engine", tls: map[string]any{"engine": ""}},
		{name: "go_engine", tls: map[string]any{"engine": "go"}},
		{name: "unsupported_engine", tls: map[string]any{"engine": "unknown"}, want: []string{engine}},
		{name: "non_string_engine", tls: map[string]any{"engine": []any{}}, want: []string{engine}},
		{name: "disabled_ech", tls: map[string]any{"ech": map[string]any{"enabled": false}}},
		{name: "enabled_ech", tls: map[string]any{"ech": map[string]any{"enabled": true}}, want: []string{ech}},
		{name: "malformed_ech", tls: map[string]any{"ech": []any{}}, want: []string{ech}},
		{
			name: "unsupported_fields",
			tls:  map[string]any{"Kernel_TX": false, "kernel_rx": false, "spoof": nil, "spoof_method": ""},
			want: []string{
				"outbound.tls.Kernel_TX is not supported",
				"outbound.tls.kernel_rx is not supported",
				"outbound.tls.spoof is not supported",
				"outbound.tls.spoof_method is not supported",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			outbound := map[string]any{"type": "vless", "server": "203.0.113.10", "server_port": 443}
			if tc.tls != nil {
				outbound["tls"] = tc.tls
			}
			raw := func(value map[string]any) string {
				t.Helper()
				data, err := json.Marshal(value)
				require.NoError(t, err)
				return string(data)
			}
			before := raw(outbound)
			cfg := &Config{Connections: []Connection{
				{ID: "edge", Type: ConnSingBox, Detour: "carrier", Outbound: outbound},
				testRouterCarrier(),
			}}
			cfg.Defaults()
			err := cfg.Validate()
			assert.Equal(t, before, raw(outbound), "validation changed raw outbound input")
			assert.Equal(t, before, raw(cfg.Connections[0].Outbound), "validation changed configured raw outbound")
			if len(tc.want) == 0 {
				require.NoError(t, err)
				return
			}
			require.Error(t, err, "validation succeeded; want %q", tc.want)
			header, body, _ := strings.Cut(err.Error(), "\n  ")
			require.Equal(t, "invalid configuration:", header, "unexpected validation error: %v", err)
			lines := strings.Split(body, "\n  ")
			for i, line := range lines {
				message, ok := strings.CutPrefix(line, prefix)
				require.True(t, ok, "unexpected diagnostic source: %q", line)
				lines[i] = message
			}
			// TLS field diagnostics follow map iteration, not field order.
			slices.Sort(lines)
			assert.Equal(t, tc.want, lines, "TLS diagnostics")
		})
	}
}

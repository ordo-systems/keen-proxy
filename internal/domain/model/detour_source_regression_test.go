package model

import (
	"strings"
	"testing"
)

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
				if err != nil {
					t.Fatalf("validation error = %v; want none", err)
				}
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
			if err == nil || err.Error() != want {
				t.Fatalf("validation error = %v; want %q", err, want)
			}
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
			if err := validateDetourPair(source, testRouterCarrier()); err != nil {
				t.Fatalf("supported source was rejected: %v", err)
			}
		})
	}
}

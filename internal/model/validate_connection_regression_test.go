package model

import (
	"fmt"
	"slices"
	"testing"
)

func TestValidateConnectionDefinitionCount(t *testing.T) {
	const unknown = `unknown type "future" (wireguard, amneziawg, link, singbox)`
	const multiple = "multiple connection definitions; expected one"
	fields := []struct {
		name string
		set  func(*Connection)
	}{
		{"wireguard", func(c *Connection) { c.WireGuard = &WireGuard{} }},
		{"amneziawg", func(c *Connection) { c.AmneziaWG = " " }},
		{"link", func(c *Connection) { c.Link = " " }},
		{"outbound", func(c *Connection) { c.Outbound = map[string]any{} }},
		{"endpoint", func(c *Connection) { c.Endpoint = map[string]any{} }},
		{"trusttunnel", func(c *Connection) { c.TrustTunnel = &TrustTunnel{} }},
	}
	cn := Connection{Type: "future"}
	assertConnectionDiagnostics(t, cn, false, false, unknown)
	for i, first := range fields {
		one := cn
		first.set(&one)
		t.Run(first.name, func(t *testing.T) {
			assertConnectionDiagnostics(t, one, false, false, unknown)
		})
		for _, second := range fields[i+1:] {
			t.Run(first.name+"+"+second.name, func(t *testing.T) {
				two := one
				second.set(&two)
				assertConnectionDiagnostics(t, two, false, false, multiple, unknown)
			})
		}
	}
}

func TestValidateConnectionProtocolDiagnostics(t *testing.T) {
	const awg = "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n" +
		"Address = 192.0.2.10/32\nListenPort = 51820\n" +
		"[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nEndpoint = peer.example:51820\n"
	const nativeSource = "detour: only standalone WireGuard, AmneziaWG, VLESS links or raw VLESS outbounds are supported"
	const vless = "vless://11111111-2222-3333-4444-555555555555@peer.example:443?security=tls"
	cases := []struct {
		name                        string
		connection                  Connection
		detourTarget, routerCarrier bool
		want                        []string
	}{
		{"missing wireguard stops validation",
			Connection{Type: ConnWireGuard, Detour: "carrier", Subscription: "feed"}, true, false,
			[]string{"missing wireguard section"}},
		{"wireguard checks precede source checks even for a target",
			Connection{Type: ConnWireGuard, Detour: "carrier", WireGuard: &WireGuard{Peer: WGPeer{Endpoint: "peer.example:51820"}}},
			true, true, []string{"empty private_key", "missing address", "empty peer.public_key", "detour: WireGuard peer Endpoint must be a non-virtual IP literal with a port from 1 to 65535"}},
		{"wireguard carrier", detourWGConnection("", "peer.example:51820", ""), true, false,
			[]string{"detour: carrier peer Endpoint must be an IP literal with a port from 1 to 65535"}},
		{"standalone wireguard accepts hostname", detourWGConnection("", "peer.example:51820", ""), false, false, nil},
		{"missing amneziawg still checks source eligibility",
			Connection{Type: ConnAmneziaWG, Detour: "carrier", Subscription: "feed"}, false, false,
			[]string{"missing amneziawg profile", nativeSource}},
		{"bad amneziawg profile is redacted",
			Connection{Type: ConnAmneziaWG, AmneziaWG: "[Interface]\nPrivateKey = fixture-secret", Detour: "carrier"}, false, false,
			[]string{"amneziawg: line 2: invalid private_key: expected a base64 32-byte key"}},
		{"amneziawg native source", Connection{Type: ConnAmneziaWG, AmneziaWG: awg, Detour: "carrier"}, true, false,
			[]string{"detour: AmneziaWG peer Endpoint must be an IP literal", "detour: AmneziaWG ListenPort must be zero for a detoured tunnel"}},
		{"amneziawg router source", Connection{Type: ConnAmneziaWG, AmneziaWG: awg, Detour: "carrier"}, false, true,
			[]string{"detour: AmneziaWG peer Endpoint must be a non-virtual IP literal"}},
		{"amneziawg carrier", Connection{Type: ConnAmneziaWG, AmneziaWG: awg}, true, false,
			[]string{"detour: carrier peer Endpoint must be an IP literal"}},
		{"missing link still checks source eligibility", Connection{Type: ConnLink, Detour: "carrier", Subscription: "feed"}, false, false,
			[]string{"missing link", nativeSource}},
		{"parsed link native source", Connection{Type: ConnLink, Link: vless, Detour: "carrier"}, false, false,
			[]string{"detour: VLESS server must be an IP literal"}},
		{"parsed link router source", Connection{Type: ConnLink, Link: vless, Detour: "carrier"}, false, true,
			[]string{"detour: server must be a non-virtual IP literal"}},
		{"missing raw object stops validation", Connection{Type: ConnSingBox, Detour: "carrier"}, false, false,
			[]string{"outbound or endpoint is required"}},
		{"empty raw outbound is present", Connection{Type: ConnSingBox, Outbound: map[string]any{}}, false, false,
			[]string{"sing-box object is missing type"}},
		{"raw outbound takes precedence", Connection{Type: ConnSingBox, Detour: "carrier",
			Outbound: map[string]any{"type": 42, "tag": nil}, Endpoint: map[string]any{"type": "vless"}}, false, false,
			[]string{"multiple connection definitions; expected one", "sing-box object is missing type", "tag must not be set; it is derived from id", nativeSource}},
		{"raw endpoint validates without becoming a detour outbound", Connection{Type: ConnSingBox, Detour: "carrier",
			Endpoint: map[string]any{"type": "vless", "tag": ""}}, false, false,
			[]string{"tag must not be set; it is derived from id", nativeSource}},
		{"raw vless outbound is passed to the detour check", Connection{Type: ConnSingBox, Detour: "carrier",
			Outbound: map[string]any{"type": "vless", "server": "192.0.2.11"}}, false, false, nil},
		{"legacy trusttunnel continues to detour checks", Connection{Type: ConnTrustTunnel, Detour: "carrier"}, false, false,
			[]string{nativeSource}},
		{"unknown protocol precedes detour diagnostics", Connection{Type: "future", Detour: "carrier"}, false, false,
			[]string{`unknown type "future" (wireguard, amneziawg, link, singbox)`, nativeSource}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertConnectionDiagnostics(t, tc.connection, tc.detourTarget, tc.routerCarrier, tc.want...)
		})
	}
}

func assertConnectionDiagnostics(t *testing.T, cn Connection, target, router bool, want ...string) {
	t.Helper()
	cn.ID = "edge"
	var got []string
	validateConnection(&cn, target, router, nil, func(format string, args ...any) {
		got = append(got, fmt.Sprintf(format, args...))
	})
	expected := make([]string, len(want))
	for i, diagnostic := range want {
		expected[i] = `connection "edge": ` + diagnostic
	}
	if !slices.Equal(got, expected) {
		t.Fatalf("diagnostics = %q; want %q", got, expected)
	}
}

func TestValidateConnectionRejectedLinkCallback(t *testing.T) {
	const malformed = "vless://11111111-2222-3333-4444-555555555555@192.0.2.12:443?path=/fixture-secret;tail"
	const legacy = "anytls://fixture-password@192.0.2.12:443?security=none"
	const unsupported = "vless://11111111-2222-3333-4444-555555555555@192.0.2.12:443?type=kcp"
	const malformedDiagnostic = `connection "edge": link has a malformed query; correct the link and apply`
	const legacyDiagnostic = `connection "edge": link: security="none" is not supported: TLS is required`
	const genericDiagnostic = `connection "edge": link: transport type="kcp" is not supported`
	const multiple = `connection "edge": multiple connection definitions; expected one`
	const ineligible = `connection "edge": detour: only standalone WireGuard, AmneziaWG, VLESS links or raw VLESS outbounds are supported`
	const callback = "allow-rejected-link callback"
	cases := []struct {
		name, link        string
		policy            *bool
		mixed, subscribed bool
		want              []string
	}{
		{"malformed without policy", malformed, nil, false, false, []string{malformedDiagnostic}},
		{"malformed denied", malformed, new(false), false, false, []string{callback, malformedDiagnostic}},
		{"malformed allowed but source still checked", malformed, new(true), true, true, []string{multiple, callback, ineligible}},
		{"legacy without policy", legacy, nil, false, false, []string{legacyDiagnostic}},
		{"legacy denied", legacy, new(false), false, false, []string{callback, legacyDiagnostic}},
		{"legacy allowed", legacy, new(true), false, false, []string{callback}},
		{"other parse error never consults policy", unsupported, new(true), false, false, []string{genericDiagnostic}},
		{"missing link never consults policy", "", new(true), false, false, []string{`connection "edge": missing link`}},
		{"parsed link never consults policy", "socks5://192.0.2.12:1080", new(true), false, false, []string{ineligible}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cn := Connection{ID: "edge", Type: ConnLink, Link: tc.link, Detour: "carrier"}
			if tc.mixed {
				cn.Endpoint = map[string]any{}
			}
			if tc.subscribed {
				cn.Subscription = "feed"
			}
			var got []string
			var policy func(*Connection) bool
			if tc.policy != nil {
				policy = func(candidate *Connection) bool {
					if candidate != &cn {
						t.Error("policy did not receive the connection being validated")
					}
					got = append(got, callback)
					return *tc.policy
				}
			}
			validateConnection(&cn, false, false, policy, func(format string, args ...any) {
				got = append(got, fmt.Sprintf(format, args...))
			})
			if !slices.Equal(got, tc.want) {
				t.Fatalf("events = %q; want %q", got, tc.want)
			}
		})
	}
}

func TestValidateConnectionRejectedLinkEntryPoints(t *testing.T) {
	const link = "anytls://fixture-password@192.0.2.12:443?security=none"
	const want = "invalid configuration:\n  " + `connection "edge": link: security="none" is not supported: TLS is required`
	cfg := &Config{Connections: []Connection{{ID: "edge", Type: ConnLink, Link: link, Disabled: true}}}
	cfg.Defaults()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("saved configuration must be loadable for repair: %v", err)
	}
	if err := cfg.ValidateImport(); err == nil || err.Error() != want {
		t.Fatalf("import error = %v; want %q", err, want)
	}
	saved := cfg.Clone()
	reads := 0
	current := func() *Config { reads++; return saved }
	if err := cfg.ValidateDraftAgainst(current); err != nil || reads != 1 {
		t.Fatalf("unchanged inactive draft: error = %v, snapshot reads = %d; want nil, 1", err, reads)
	}
	cfg.Connections[0].Disabled = false
	reads = 0
	if err := cfg.ValidateDraftAgainst(current); err == nil || err.Error() != want || reads != 0 {
		t.Fatalf("enabled draft: error = %v, snapshot reads = %d; want %q, 0", err, reads, want)
	}
}

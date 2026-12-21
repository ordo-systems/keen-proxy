package model

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestActiveChainSelectionRegression(t *testing.T) {
	tests := []struct {
		name        string
		target      string
		connections []Connection
		feeds       []Subscription
		want        []string
	}{
		{
			name:   "fallback_order_skips_inactive_members",
			target: "primary",
			connections: []Connection{
				{ID: "last", Subscription: "on", Fallback: TargetDirect},
				{ID: "feed-member", Subscription: "off", Fallback: "last"},
				{ID: "primary", Fallback: "disabled"},
				{ID: "disabled", Disabled: true, Fallback: "feed-member"},
			},
			feeds: []Subscription{{ID: "off", Disabled: true}, {ID: "on"}},
			want:  []string{"primary", "last", TargetDirect},
		},
		{
			name:   "duplicate_uses_first_fallback_but_any_active_profile",
			target: "duplicate",
			connections: []Connection{
				{ID: "duplicate", Subscription: "off", Fallback: "backup"},
				{ID: "duplicate", Disabled: true, Fallback: TargetDirect},
				{ID: "duplicate", Subscription: "missing-feed", Fallback: TargetDirect},
				{ID: "duplicate", Fallback: TargetDirect},
				{ID: "backup"},
			},
			feeds: []Subscription{{ID: "off", Disabled: true}},
			want:  []string{"duplicate", "backup"},
		},
		{
			name:   "disabled_chain_can_explicitly_fall_back_to_direct",
			target: "disabled",
			connections: []Connection{
				{ID: "disabled", Disabled: true, Fallback: TargetDirect},
				{ID: TargetDirect, Disabled: true},
			},
			want: []string{TargetDirect},
		},
		{
			name:   "no_usable_member_blocks",
			target: "off",
			connections: []Connection{
				{ID: "off", Subscription: "off", Fallback: "disabled"},
				{ID: "disabled", Disabled: true, Fallback: "missing"},
				{ID: "unrelated"},
			},
			feeds: []Subscription{{ID: "off", Disabled: true}},
			want:  []string{TargetBlock},
		},
		{
			name:   "missing_target_with_nil_connections_blocks",
			target: "missing",
			want:   []string{TargetBlock},
		},
		{
			name:        "empty_target_with_empty_connections_blocks",
			connections: []Connection{},
			want:        []string{TargetBlock},
		},
		{
			name:   "cycle_does_not_repeat_members",
			target: "first",
			connections: []Connection{
				{ID: "second", Fallback: "first"},
				{ID: "first", Fallback: "second"},
			},
			want: []string{"first", "second"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{Connections: slices.Clone(tt.connections), Subscriptions: slices.Clone(tt.feeds)}
			got := cfg.ActiveChain(tt.target)
			require.Equal(t, tt.want, got, "effective chain")
			other := cfg.ActiveChain(tt.target)
			got[0] = "changed-output"
			assert.Equal(t, tt.want, other, "changing one result changed another live result")
			assert.Equal(t, tt.want, cfg.ActiveChain(tt.target), "changing the result changed a subsequent chain")
			assert.Equal(t, tt.connections, cfg.Connections, "active-chain selection changed the input configuration")
			assert.Equal(t, tt.feeds, cfg.Subscriptions, "active-chain selection changed the input configuration")
		})
	}
}

func TestNormalizeConnectionLegacyPayloads(t *testing.T) {
	const (
		directLink        = "tt://?placeholder"
		paddedLink        = "\t tt://?placeholder "
		otherLink         = "tt://?different"
		otherProtocol     = "legacy trusttunnel connection also has another protocol section; refusing to drop it"
		missingLegacyLink = "legacy trusttunnel connection requires trusttunnel.link"
		clashingLinks     = "trusttunnel.link conflicts with link; refusing to drop either"
		clashingType      = `trusttunnel.link conflicts with type "singbox"; refusing to drop it`
		clashingSection   = `trusttunnel section conflicts with type "singbox"; refusing to drop it`
	)
	cases := []struct {
		name        string
		input       func() Connection
		wantErr     string
		clearLegacy bool
		wantLink    string
	}{
		{
			name: "legacy alone",
			input: func() Connection {
				return Connection{Type: ConnTrustTunnel, TrustTunnel: &TrustTunnel{Link: paddedLink, Binary: "/synthetic/client", SocksPort: 17001}}
			},
			clearLegacy: true, wantLink: directLink,
		},
		{
			name: "legacy with equivalent current link",
			input: func() Connection {
				return Connection{Type: ConnTrustTunnel, Link: " " + directLink, TrustTunnel: &TrustTunnel{Link: paddedLink}}
			},
			clearLegacy: true, wantLink: directLink,
		},
		{
			name: "legacy with missing section",
			input: func() Connection {
				return Connection{Type: ConnTrustTunnel, Link: directLink}
			},
			wantErr: missingLegacyLink,
		},
		{
			name: "legacy link required even with current link",
			input: func() Connection {
				return Connection{Type: ConnTrustTunnel, Link: directLink, TrustTunnel: &TrustTunnel{Link: " \t "}}
			},
			wantErr: missingLegacyLink,
		},
		{
			name: "legacy with different link",
			input: func() Connection {
				return Connection{Type: ConnTrustTunnel, Link: otherLink, TrustTunnel: &TrustTunnel{Link: paddedLink}}
			},
			wantErr: "link conflicts with trusttunnel.link; refusing to drop either",
		},
		{
			name: "legacy with whitespace-only current link",
			input: func() Connection {
				return Connection{Type: ConnTrustTunnel, Link: " \t ", TrustTunnel: &TrustTunnel{Link: paddedLink}}
			},
			wantErr: "link conflicts with trusttunnel.link; refusing to drop either",
		},
		{
			name: "wireguard conflict before missing legacy",
			input: func() Connection {
				return Connection{Type: ConnTrustTunnel, WireGuard: &WireGuard{}}
			},
			wantErr: otherProtocol,
		},
		{
			name: "amneziawg conflict before differing links",
			input: func() Connection {
				return Connection{Type: ConnTrustTunnel, AmneziaWG: " \t ", Link: otherLink, TrustTunnel: &TrustTunnel{Link: directLink}}
			},
			wantErr: otherProtocol,
		},
		{
			name: "empty outbound still conflicts",
			input: func() Connection {
				return Connection{Type: ConnTrustTunnel, Outbound: map[string]any{}, TrustTunnel: &TrustTunnel{Link: directLink}}
			},
			wantErr: otherProtocol,
		},
		{
			name: "empty endpoint still conflicts",
			input: func() Connection {
				return Connection{Type: ConnTrustTunnel, Endpoint: map[string]any{}, TrustTunnel: &TrustTunnel{Link: directLink}}
			},
			wantErr: otherProtocol,
		},
		{
			name: "current link without legacy section stays verbatim",
			input: func() Connection {
				return Connection{Type: ConnLink, Link: paddedLink}
			},
		},
		{
			name: "current link wins over equivalent legacy link without trimming",
			input: func() Connection {
				return Connection{Type: ConnLink, Link: paddedLink, TrustTunnel: &TrustTunnel{Link: directLink}}
			},
			clearLegacy: true, wantLink: paddedLink,
		},
		{
			name: "current link with obsolete process fields",
			input: func() Connection {
				return Connection{Type: ConnLink, Link: paddedLink, TrustTunnel: &TrustTunnel{Link: " \t ", Binary: "/synthetic/client"}}
			},
			clearLegacy: true, wantLink: paddedLink,
		},
		{
			name: "absent current and legacy links still drop obsolete section",
			input: func() Connection {
				return Connection{Type: ConnLink, TrustTunnel: &TrustTunnel{SocksPort: 17001}}
			},
			clearLegacy: true,
		},
		{
			name: "current whitespace does not adopt a legacy link",
			input: func() Connection {
				return Connection{Type: ConnLink, Link: " \t ", TrustTunnel: &TrustTunnel{Link: directLink}}
			},
			wantErr: "type link is missing link and also has trusttunnel.link; refusing to choose one",
		},
		{
			name: "current and legacy links disagree",
			input: func() Connection {
				return Connection{Type: ConnLink, Link: otherLink, TrustTunnel: &TrustTunnel{Link: directLink}}
			},
			wantErr: clashingLinks,
		},
		{
			name: "link conflict before type conflict",
			input: func() Connection {
				return Connection{Type: ConnSingBox, Link: otherLink, TrustTunnel: &TrustTunnel{Link: directLink}}
			},
			wantErr: clashingLinks,
		},
		{
			name: "matching links do not override the declared type",
			input: func() Connection {
				return Connection{Type: ConnSingBox, Link: paddedLink, TrustTunnel: &TrustTunnel{Link: directLink}}
			},
			wantErr: clashingType,
		},
		{
			name: "absent current link does not override the declared type",
			input: func() Connection {
				return Connection{Type: ConnSingBox, TrustTunnel: &TrustTunnel{Link: directLink}}
			},
			wantErr: clashingType,
		},
		{
			name: "blank legacy section still conflicts with a non-link type",
			input: func() Connection {
				return Connection{Type: ConnSingBox, Link: paddedLink, TrustTunnel: &TrustTunnel{Link: " \t "}}
			},
			wantErr: clashingSection,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, want := tc.input(), tc.input()
			got.ID, got.Name, got.Disabled, got.Fallback = "synthetic", "Test connection", true, TargetDirect
			want.ID, want.Name, want.Disabled, want.Fallback = "synthetic", "Test connection", true, TargetDirect
			if tc.clearLegacy {
				want.Type, want.Link, want.TrustTunnel = ConnLink, tc.wantLink, nil
			}
			var wantErrs []string
			if tc.wantErr != "" {
				wantErrs = []string{`connection "synthetic": ` + tc.wantErr}
			}
			cfg := Config{Connections: []Connection{got}}
			for pass := 1; pass <= 2; pass++ {
				assert.Equal(t, wantErrs, cfg.normalizeConnections(), "pass %d diagnostics", pass)
				assert.Equal(t, want, cfg.Connections[0], "pass %d connection", pass)
			}
		})
	}
}

func TestNormalizeConnectionDefaultsAndValidation(t *testing.T) {
	const link = "socks5://proxy.example:1080"
	fixture := func() []Connection {
		return []Connection{
			{ID: "first", Type: ConnTrustTunnel, TrustTunnel: &TrustTunnel{Link: " \t" + link}},
			{ID: "missing", Type: ConnTrustTunnel, TrustTunnel: &TrustTunnel{Link: "\t", Binary: "/synthetic/client"}},
			{ID: "both", Type: ConnLink, Link: link, TrustTunnel: &TrustTunnel{Link: " socks5://other.example:1080 "}},
			{ID: "last", Type: ConnLink, Link: link, TrustTunnel: &TrustTunnel{Link: " " + link + " "}},
		}
	}
	want := fixture()
	want[0] = Connection{ID: "first", Type: ConnLink, Link: link}
	want[3] = Connection{ID: "last", Type: ConnLink, Link: link}
	const wantErr = `invalid configuration:
  connection "missing": legacy trusttunnel connection requires trusttunnel.link
  connection "both": trusttunnel.link conflicts with link; refusing to drop either
  schema_version: version 1 is supported, got 2
  connection "both": multiple connection definitions; expected one`

	t.Run("Defaults", func(t *testing.T) {
		cfg := Config{Connections: fixture()}
		for pass := 1; pass <= 2; pass++ {
			cfg.Defaults()
			assert.Equal(t, want, cfg.Connections, "Defaults pass %d", pass)
		}
	})
	t.Run("Validate", func(t *testing.T) {
		cfg := Config{}
		cfg.Defaults()
		cfg.Connections = fixture()
		cfg.SchemaVersion = 2
		for pass := 1; pass <= 2; pass++ {
			assert.EqualError(t, cfg.Validate(), wantErr, "Validate pass %d", pass)
			assert.Equal(t, want, cfg.Connections, "Validate pass %d", pass)
		}
	})
}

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
	if len(want) == 0 {
		require.Empty(t, got)
		return
	}
	expected := make([]string, len(want))
	for i, diagnostic := range want {
		expected[i] = `connection "edge": ` + diagnostic
	}
	require.Equal(t, expected, got)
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
					assert.Same(t, &cn, candidate, "policy did not receive the connection being validated")
					got = append(got, callback)
					return *tc.policy
				}
			}
			validateConnection(&cn, false, false, policy, func(format string, args ...any) {
				got = append(got, fmt.Sprintf(format, args...))
			})
			require.Equal(t, tc.want, got)
		})
	}
}

func TestValidateConnectionRejectedLinkEntryPoints(t *testing.T) {
	const link = "anytls://fixture-password@192.0.2.12:443?security=none"
	const want = "invalid configuration:\n  " + `connection "edge": link: security="none" is not supported: TLS is required`
	cfg := &Config{Connections: []Connection{{ID: "edge", Type: ConnLink, Link: link, Disabled: true}}}
	cfg.Defaults()
	require.NoError(t, cfg.Validate(), "saved configuration must be loadable for repair")
	require.EqualError(t, cfg.ValidateImport(), want)
	saved := cfg.Clone()
	reads := 0
	current := func() *Config { reads++; return saved }
	require.NoError(t, cfg.ValidateDraftAgainst(current), "unchanged inactive draft")
	require.Equal(t, 1, reads, "unchanged inactive draft snapshot reads")
	cfg.Connections[0].Disabled = false
	reads = 0
	require.EqualError(t, cfg.ValidateDraftAgainst(current), want, "enabled draft")
	require.Equal(t, 0, reads, "enabled draft snapshot reads")
}

func TestRouterCarrierInterfaceIdentity(t *testing.T) {
	limit := strings.Repeat("r", 15)
	for _, tt := range []struct {
		name string
		edit func(*Connection)
		want string
	}{
		{name: "plain", want: "wg-router"},
		{name: "nil"},
		{name: "disabled", edit: func(c *Connection) { c.Disabled = true }, want: "wg-router"},
		{name: "wrong_kind", edit: func(c *Connection) { c.Type = ConnLink }},
		{name: "endpoint_present", edit: func(c *Connection) { c.Endpoint = map[string]any{} }},
		{name: "has_detour", edit: func(c *Connection) { c.Detour = "other" }},
		{name: "has_subscription", edit: func(c *Connection) { c.Subscription = "feed" }},
		{name: "extra_field", edit: func(c *Connection) { c.Outbound["label"] = "fixture" }},
		{name: "wrong_outbound_type", edit: func(c *Connection) { c.Outbound["type"] = "socks" }},
		{name: "missing_name", edit: func(c *Connection) {
			delete(c.Outbound, "bind_interface")
			c.Outbound["label"] = "fixture"
		}},
		{name: "nonstring_name", edit: func(c *Connection) { c.Outbound["bind_interface"] = false }},
		{name: "blank_name", edit: func(c *Connection) { c.Outbound["bind_interface"] = " \t" }},
		{name: "nul_name", edit: func(c *Connection) { c.Outbound["bind_interface"] = "wg\x00" }},
		{name: "name_at_limit", edit: func(c *Connection) { c.Outbound["bind_interface"] = limit }, want: limit},
		{name: "name_over_limit", edit: func(c *Connection) { c.Outbound["bind_interface"] = limit + "r" }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var carrier *Connection
			if tt.name != "nil" {
				c := testRouterCarrier()
				carrier = &c
			}
			if tt.edit != nil {
				tt.edit(carrier)
			}
			var before *Connection
			if carrier != nil {
				c := *carrier
				c.Outbound, c.Endpoint = maps.Clone(c.Outbound), maps.Clone(c.Endpoint)
				before = &c
			}
			assert.Equal(t, tt.want, carrier.RouterCarrierInterface(), "carrier interface")
			assert.Equal(t, before, carrier, "carrier changed")
		})
	}
}

func TestRouterCarrierOutboundFieldValidation(t *testing.T) {
	const prefix = `connection "edge": detour: `
	validate := func(t *testing.T, newOutbound func() map[string]any) error {
		t.Helper()
		outbound := newOutbound()
		cfg := &Config{Connections: []Connection{
			{ID: "edge", Type: ConnSingBox, Detour: "carrier", Outbound: outbound},
			testRouterCarrier(),
		}}
		cfg.Defaults()
		err := cfg.Validate()
		want := newOutbound()
		assert.Equal(t, want, cfg.Connections[0].Outbound, "validation changed configured raw outbound")
		assert.Equal(t, want, outbound, "validation changed input raw outbound")
		return err
	}
	check := func(t *testing.T, err error, first, fields, last []string) {
		t.Helper()
		require.Error(t, err, "expected invalid outbound to be rejected")
		lines := strings.Split(err.Error(), "\n  ")
		require.Len(t, lines, 1+len(first)+len(fields)+len(last), "unexpected diagnostics: %v", err)
		require.Equal(t, "invalid configuration:", lines[0], "unexpected diagnostics: %v", err)
		lines = lines[1:]
		for i, line := range lines {
			require.True(t, strings.HasPrefix(line, prefix), "unexpected diagnostic source: %q", line)
			lines[i] = strings.TrimPrefix(line, prefix)
		}
		// Field diagnostics follow Go map iteration; the surrounding checks do not.
		middle := lines[len(first) : len(lines)-len(last)]
		if len(first) > 0 {
			assert.Equal(t, first, lines[:len(first)], "leading diagnostics")
		}
		assert.ElementsMatch(t, fields, middle, "field diagnostics")
		if len(last) > 0 {
			assert.Equal(t, last, lines[len(lines)-len(last):], "trailing diagnostics")
		}
	}

	t.Run("canonical_unreserved_keys", func(t *testing.T) {
		require.NoError(t, validate(t, func() map[string]any {
			return map[string]any{
				"type": "socks", "server": "2001:db8::10", "server_port": 1080,
				"udp_over_tcp": map[string]any{"enabled": true, "version": 2},
				"":             nil, "az09_": []any{"unchanged"},
			}
		}), "canonical unreserved keys were rejected")
	})

	t.Run("aliases_and_noncanonical_keys", func(t *testing.T) {
		keys := []string{"Server", "\u017ferver", "BIND_INTERFACE", "`a", "z{", "/0", "9:", "a-b", "a\x00b", "\xff"}
		err := validate(t, func() map[string]any {
			fields := map[string]any{"type": "socks", "server": "203.0.113.10", "version": "4"}
			for _, key := range keys {
				fields[key] = "not-normalized"
			}
			return fields
		})
		var want []string
		for _, key := range keys {
			want = append(want, fmt.Sprintf("outbound field %q must use its canonical name", key))
		}
		check(t, err, nil, want, nil)
	})

	t.Run("reserved_fields_are_rejected_by_presence", func(t *testing.T) {
		keys := []string{
			"bind_interface", "inet4_bind_address", "inet6_bind_address",
			"protect_path", "routing_mark", "netns", "tcp_multi_path",
			"domain_resolver", "domain_strategy", "network_strategy", "network_type",
			"fallback_network_type", "fallback_delay", "realm", "plugin", "plugin_opts",
		}
		err := validate(t, func() map[string]any {
			fields := map[string]any{"type": "trojan", "server": "203.0.113.10", "detour": nil}
			for _, key := range keys {
				fields[key] = nil
			}
			return fields
		})
		want := []string{"conflicts with outbound.detour"}
		for _, key := range keys {
			want = append(want, fmt.Sprintf("outbound field %q is not supported with a router interface carrier", key))
		}
		check(t, err, nil, want, nil)
	})

	t.Run("diagnostic_phases", func(t *testing.T) {
		err := validate(t, func() map[string]any {
			return map[string]any{
				"type": "socks", "server": "::ffff:127.0.0.1", "server_port": 1080,
				"udp_over_tcp": map[string]any{"enabled": true, "Enabled": false},
				"tls":          map[string]any{"ech": map[string]any{"enabled": true}},
				"Detour":       "not-normalized", "detour": "direct", "domain_resolver": "unused",
			}
		})
		check(t, err, []string{
			"server must be a non-virtual IP literal",
			"SOCKS5 requires udp_over_tcp with a router interface carrier",
		}, []string{
			`outbound field "Detour" must use its canonical name`,
			"conflicts with outbound.detour",
			`outbound field "domain_resolver" is not supported with a router interface carrier`,
		}, []string{"enabled outbound.tls.ech is not supported"})
	})
}

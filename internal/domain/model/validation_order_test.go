package model

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateErrorOrderAndNormalization(t *testing.T) {
	c := &Config{}
	c.Defaults()
	c.SchemaVersion = 2
	c.System.LogLevel = "fatal"
	c.DNS.Listen = "0.0.0.0:7901"
	c.DNS.Fallback = "" // Validation is not a second application of Defaults.
	c.API.Listen = "0.0.0.0:7901"
	c.API.TLSKeyFile = "/synthetic/panel.key"
	c.API.NoTokenFrom = []string{"not-a-prefix"}
	c.DNS.Upstreams = []string{"http://192.0.2.1"}
	c.Connections = []Connection{
		{ID: "legacy", Type: ConnTrustTunnel, TrustTunnel: &TrustTunnel{Link: "  " + correctedQueryLink + " "}},
		{ID: "mixed", Type: ConnTrustTunnel, Link: correctedQueryLink, TrustTunnel: &TrustTunnel{Link: malformedQueryLink}},
		{ID: "peer", Type: ConnWireGuard, Detour: "peer", Fallback: TargetBlock},
		{ID: "failover-peer", Type: ConnSingBox, Outbound: map[string]any{"type": "socks"}},
		{ID: "peer", Type: ConnSingBox, Outbound: map[string]any{"type": "socks"}},
	}
	c.Subscriptions = []Subscription{{ID: "peer", URL: "https://feed.example/sub", Mode: SubscriptionAuto}}
	c.Failover.DownAfter = c.Failover.Interval - 1
	c.NDMSProfiles = []NDMSProfile{{ID: "policy"}, {ID: "policy"}}
	c.Groups = []Group{{Name: "foreign", Target: "missing", Countries: []string{"ru"}, NDMSProfiles: []string{"policy", "policy"}}}
	c.Networks = []Network{{Name: "home", CIDR: "2001:db8::/64", Mode: ModeFull}}
	c.Clients = []Client{{Name: "phone", MAC: "02:00:00:00:00:10", IP: "2001:db8::1", Target: TargetBlock}}

	want := `invalid configuration:
  connection "mixed": link conflicts with trusttunnel.link; refusing to drop either
  schema_version: version 1 is supported, got 2
  system.log_level: expected debug, info, warning, error or silent
  dns.listen: port 7901 is reserved for TCP interception
  api.listen: port 7901 is reserved for TCP interception
  api.no_token_from[0]: "not-a-prefix" requires a network such as 192.168.1.0/24
  dns.upstreams[0]: unknown scheme "http" (expected https, tls, or udp)
  connections[4]: duplicate id "peer"
  subscriptions[0] "peer": id collides with a connection; targets share one namespace
  connection "mixed": multiple connection definitions; expected one
  connection "peer": missing wireguard section
  connections[2] "peer": failover selector tag "failover-peer" collides with a connection id
  connections[2] "peer": detour: cannot target the connection itself
  connections[2] "peer": fallback must be a connection or direct, not block
  failover: interval must be at least 1 s; down_after and up_after must be at least interval
  ndms_profiles[1]: duplicate policy ID
  groups[0] "foreign": unknown target "missing"
  groups[0] "foreign" ndms_profiles[1]: duplicate policy ID
  groups[0] "foreign" countries[0]: "ru" requires an uppercase two-letter ISO code, such as RU
  networks[0].cidr: expected an IPv4 CIDR
  networks[0] "home": unknown target ""
  clients[0].ip: expected an IPv4 address
  clients[0] "phone": target block is not supported for devices
  api.tls_cert_file and api.tls_key_file must be set together`
	err := c.Validate()
	assert.ErrorIs(t, err, ErrIncompletePanelTLS)
	assert.EqualError(t, err, want)
	cn := c.Connections[0]
	assert.Equal(t, ConnLink, cn.Type, "legacy connection was not normalized on failure")
	assert.Equal(t, correctedQueryLink, cn.Link, "legacy connection was not normalized on failure")
	assert.Nil(t, cn.TrustTunnel, "legacy connection was not normalized on failure")
	cn = c.Connections[1]
	assert.Equal(t, ConnTrustTunnel, cn.Type, "conflicting payloads were not preserved")
	assert.Equal(t, correctedQueryLink, cn.Link, "conflicting payloads were not preserved")
	if assert.NotNil(t, cn.TrustTunnel, "conflicting payloads were not preserved") {
		assert.Equal(t, malformedQueryLink, cn.TrustTunnel.Link, "conflicting payloads were not preserved")
	}
	assert.Empty(t, c.DNS.Fallback, "Validate applied defaults to dns.fallback")
	assert.Equal(t, "ru", c.Groups[0].Countries[0], "Validate applied defaults to country")
}

func TestValidatePanelTLSOnItsOwn(t *testing.T) {
	c := &Config{}
	c.Defaults()
	c.API.TLSCertFile = "/synthetic/panel.crt"
	assert.Same(t, ErrIncompletePanelTLS, c.Validate(), "cert without key: want the unwrapped TLS sentinel")
	c.API.TLSKeyFile = "/synthetic/panel.key"
	assert.NoError(t, c.Validate(), "cert and key")
}

func TestValidateDNSListenPrecedence(t *testing.T) {
	for _, tc := range []struct {
		name    string
		listen  string
		backend string
		fakeIP  bool
		want    string
	}{
		{"fixed port before wildcard", "192.0.2.1:0", FirewallBackendNFTables, true, "dns.listen: firewall.backend nftables requires a fixed nonzero port"},
		{"fake IP before multi-LAN", "192.0.2.1:7901", FirewallBackendIPTables, true, "fake_ip: requires the IPv4 wildcard DNS listen address (0.0.0.0)"},
		{"multi-LAN before reserved port", "192.0.2.1:7901", FirewallBackendIPTables, false, "dns.listen: multiple LAN interfaces require the IPv4 wildcard address (0.0.0.0)"},
		{"reserved port on wildcard", "0.0.0.0:7901", FirewallBackendIPTables, false, "dns.listen: port 7901 is reserved for TCP interception"},
		{"ordinary wildcard listener", "0.0.0.0:5354", FirewallBackendIPTables, false, ""},
		{"ephemeral port under iptables", "0.0.0.0:0", FirewallBackendIPTables, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Config{}
			c.Defaults()
			c.Intercept.Mode = InterceptTProxy
			c.LAN.AdditionalInterfaces = []string{"br1"}
			c.Firewall.Backend = tc.backend
			c.DNS.Listen = tc.listen
			c.Groups = []Group{{Name: "manual", Target: TargetDirect, FakeIP: tc.fakeIP, Entries: []string{"example.com"}}}

			err := c.Validate()
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			var listenerErrors []string
			if err != nil {
				for _, line := range strings.Split(err.Error(), "\n  ") {
					if strings.HasPrefix(line, "dns.listen:") || strings.HasPrefix(line, "fake_ip: requires the IPv4 wildcard") {
						listenerErrors = append(listenerErrors, line)
					}
				}
			}
			assert.Equal(t, tc.want, strings.Join(listenerErrors, "\n"), "listener errors")
		})
	}
}

func TestValidateDraftReportsBaseErrorsBeforeDraftOnlyChecks(t *testing.T) {
	c := &Config{}
	c.Defaults()
	c.SchemaVersion = 2
	c.DNS.Upstreams = []string{"udp://192.0.2.1:0"}
	assert.EqualError(t, c.ValidateDraft(), "invalid configuration:\n  schema_version: version 1 is supported, got 2")
	c.SchemaVersion = 1
	assert.EqualError(t, c.ValidateDraft(), "invalid configuration:\n  dns.upstreams[0]: port must be a number from 1 to 65535")
}

func TestValidateDuplicateConnectionUsesFirstFallbackAndLastTarget(t *testing.T) {
	c := &Config{}
	c.Defaults()
	c.Connections = []Connection{
		{ID: "vpn", Type: ConnLink, Link: "socks5://192.0.2.1:1080", Fallback: "other"},
		{ID: "other", Type: ConnLink, Link: "socks5://192.0.2.2:1080", Fallback: "vpn"},
		{ID: "vpn", Type: ConnLink, Link: "socks5://192.0.2.3:1080", Subscription: "feed"},
	}
	c.Subscriptions = []Subscription{{ID: "feed", URL: "https://feed.example/sub", Mode: SubscriptionAuto}}
	c.Groups = []Group{{Name: "foreign", Target: "vpn"}}

	want := `invalid configuration:
  connections[2]: duplicate id "vpn"
  connections[1] "other": fallback cannot target subscription member "vpn"; target the subscription instead
  connections[0] "vpn": fallback cycle: vpn → other → vpn
  connections[1] "other": fallback cycle: other → vpn → other
  groups[0] "foreign": subscription member "vpn" is managed by its feed; target the subscription instead`
	assert.EqualError(t, c.Validate(), want)
}

func TestDraftValidationOrdersBaseDNSAndActiveWireGuard(t *testing.T) {
	active := detourWGConnection("active", "peer.example:0", "")
	active.WireGuard.Peer.AllowedIPs = []string{"not-a-prefix"}
	member := detourWGConnection("member", ":51820", "")
	member.Subscription = "enabled-feed"
	disabledMember := detourWGConnection("disabled-member", ":51820", "")
	disabledMember.Subscription = "disabled-feed"
	disabled := detourWGConnection("disabled", ":51820", "")
	disabled.Disabled = true
	cfg := &Config{
		Subscriptions: []Subscription{
			{ID: "enabled-feed", URL: "https://feed.example/enabled"},
			{ID: "disabled-feed", URL: "https://feed.example/disabled", Disabled: true},
		},
		Connections: []Connection{disabledMember, active, disabled, member},
	}
	cfg.Defaults()
	cfg.DNS.Upstreams = []string{"udp://192.0.2.1:0", "192.0.2.2", "tls://dns.example:0"}
	current := func() *Config {
		require.FailNow(t, "ordinary draft must not read the current snapshot")
		return nil
	}

	cfg.API.TLSKeyFile = "synthetic-key"
	require.ErrorIs(t, cfg.ValidateDraftAgainst(current), ErrIncompletePanelTLS, "base error")
	cfg.API.TLSKeyFile = ""
	require.NoError(t, cfg.Validate(), "saved configuration must still load")
	want := strings.Join([]string{
		"invalid configuration:",
		"  dns.upstreams[0]: port must be a number from 1 to 65535",
		"  dns.upstreams[2]: port must be a number from 1 to 65535",
		`  connection "active": peer.endpoint: port must be a number from 1 to 65535`,
		`  connection "active": private_key: must be a 32-byte key in standard base64`,
		`  connection "active": peer.public_key: must be a 32-byte key in standard base64`,
		`  connection "active": peer.allowed_ips[0]: must be a CIDR prefix`,
		`  connection "member": peer.endpoint: missing host`,
		`  connection "member": private_key: must be a 32-byte key in standard base64`,
		`  connection "member": peer.public_key: must be a 32-byte key in standard base64`,
	}, "\n")
	require.EqualError(t, cfg.ValidateDraftAgainst(current), want, "draft error")
}

func TestDraftValidationRetainsOnlyUnchangedInactiveLegacyLinks(t *testing.T) {
	const legacy = "anytls://fixture-password@192.0.2.12:443?security=none"
	const legacyError = `connection "legacy": link: security="none" is not supported: TLS is required`
	const malformedError = `connection "malformed": link has a malformed query; correct the link and apply`
	for _, tc := range []struct {
		name        string
		change      func(*Config, *Config)
		nilSnapshot bool
		want        string
	}{
		{name: "both inactive"},
		{name: "nil snapshot", nilSnapshot: true, want: "invalid configuration:\n  " + legacyError + "\n  " + malformedError},
		{name: "changed saved ID", change: func(_, saved *Config) { saved.Connections[0].ID = "other" }, want: "invalid configuration:\n  " + legacyError},
		{name: "changed saved type", change: func(_, saved *Config) { saved.Connections[0].Type = ConnSingBox }, want: "invalid configuration:\n  " + legacyError},
		{name: "changed saved feed", change: func(_, saved *Config) { saved.Connections[0].Subscription = "other" }, want: "invalid configuration:\n  " + legacyError},
		{name: "changed saved link", change: func(_, saved *Config) { saved.Connections[0].Link = correctedQueryLink }, want: "invalid configuration:\n  " + legacyError},
		{name: "enabled connection", change: func(cfg, _ *Config) { cfg.Connections[0].Disabled = false }, want: "invalid configuration:\n  " + legacyError},
		{name: "enabled feed", change: func(cfg, _ *Config) { cfg.Subscriptions[0].Disabled = false }, want: "invalid configuration:\n  " + malformedError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{
				Subscriptions: []Subscription{{ID: "feed", Disabled: true, URL: "https://feed.example/profiles"}},
				Connections: []Connection{
					{ID: "legacy", Type: ConnLink, Link: legacy, Disabled: true},
					{ID: "malformed", Type: ConnLink, Link: malformedQueryLink, Subscription: "feed"},
				},
			}
			cfg.Defaults()
			saved := cfg.Clone()
			// Saved activation and unrelated metadata do not participate in matching.
			saved.Connections[0].Disabled = false
			saved.Connections[1].Name = "saved name"
			saved.Subscriptions[0].Disabled = false
			if tc.change != nil {
				tc.change(cfg, saved)
			}
			cfg = cfg.Clone() // Match the round-trip representation before comparing ownership.
			savedBefore, draftBefore := saved.Clone(), cfg.Clone()
			reads := 0
			err := cfg.ValidateDraftAgainst(func() *Config {
				reads++
				if tc.nilSnapshot {
					return nil
				}
				return saved
			})
			assert.Equal(t, 1, reads, "snapshot reads")
			if tc.want == "" {
				assert.NoError(t, err, "draft error")
			} else {
				assert.EqualError(t, err, tc.want, "draft error")
			}
			assert.Equal(t, savedBefore, saved, "validation rewrote the saved snapshot")
			assert.Equal(t, draftBefore, cfg, "validation rewrote the canonical draft")
		})
	}
}

func TestDraftValidationNormalizesDraftButNotSavedSnapshot(t *testing.T) {
	const link = malformedQueryLink
	cfg := &Config{}
	cfg.Defaults()
	cfg.Connections = []Connection{{
		ID: "legacy", Type: ConnTrustTunnel, Disabled: true,
		TrustTunnel: &TrustTunnel{Link: " " + link + " "},
	}}
	saved := cfg.Clone()
	savedBefore := saved.Clone()
	calls := 0
	err := cfg.ValidateDraftAgainst(func() *Config {
		calls++
		cn := cfg.Connections[0]
		assert.Equal(t, ConnLink, cn.Type, "snapshot requested before draft normalization")
		assert.Equal(t, link, cn.Link, "snapshot requested before draft normalization")
		assert.Nil(t, cn.TrustTunnel, "snapshot requested before draft normalization")
		return saved
	})
	const want = "invalid configuration:\n  " + `connection "legacy": link has a malformed query; correct the link and apply`
	require.Equal(t, 1, calls, "snapshot reads")
	require.EqualError(t, err, want)
	require.Equal(t, savedBefore, saved, "validation normalized the saved snapshot in place")
}

func TestDraftValidationChecksCurrentDraftAfterSnapshotCallback(t *testing.T) {
	cfg := &Config{Connections: []Connection{
		detourWGConnection("wg", "192.0.2.1:51820", ""),
		{ID: "retained", Type: ConnLink, Link: malformedQueryLink, Disabled: true},
	}}
	cfg.Defaults()
	saved := cfg.Clone()
	err := cfg.ValidateDraftAgainst(func() *Config {
		// The draft-only pass has historically read the live draft after base validation.
		cfg.Connections[0].WireGuard = nil
		cfg.DNS.Upstreams = []string{"unknown://dns.example", "udp://192.0.2.1:0"}
		return saved
	})
	const want = "invalid configuration:\n  dns.upstreams[1]: port must be a number from 1 to 65535"
	require.EqualError(t, err, want, "draft error")
}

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

func TestClientIdentityValidationDiagnosticOrder(t *testing.T) {
	for _, tt := range []struct {
		name    string
		clients []Client
		want    string
	}{
		{
			name: "invalid_fields_in_phase_order",
			clients: []Client{{
				Name: "device", MAC: "not-a-mac", IP: "2001:db8::11",
				Mode: "other", Target: "missing", DirectSourceIPv4: "2001:db8::5",
			}},
			want: `
  clients[0].direct_source_ipv4: expected a global unicast IPv4 address or system
  clients[0] "device": mac: address not-a-mac: invalid MAC address
  clients[0].ip: expected an IPv4 address
  clients[0] "device": unknown mode "other"
  clients[0] "device": unknown target "missing"`,
		},
		{
			name: "normalized_mac_and_conflicting_pins",
			clients: []Client{
				{Name: "first", MAC: "02:00:00:00:00:AB", IP: "192.0.2.10", DirectSourceIPv4: "192.0.2.100"},
				{Name: "second", MAC: "02-00-00-00-00-ab", IP: "192.0.2.10", DirectSourceIPv4: "192.0.2.101", Target: TargetBlock},
				{Name: "third", MAC: "02:00:00:00:00:AC", IP: "192.0.2.10", DirectSourceIPv4: "192.0.2.101"},
				{Name: "fourth", MAC: "02:00:00:00:00:AD", IP: "192.0.2.10", DirectSourceIPv4: "192.0.2.100"},
			},
			want: `
  clients[1] "second": duplicate mac 02:00:00:00:00:ab
  clients[1].ip: shares a pinned IPv4 with clients[0] but has a different effective Direct source
  clients[1] "second": target block is not supported for devices
  clients[2].ip: shares a pinned IPv4 with clients[0] but has a different effective Direct source`,
		},
		{
			name: "optional_and_compatible_pins",
			clients: []Client{
				{Name: "unpinned", MAC: "02:00:00:00:00:01"},
				{Name: "ordinary", MAC: "02:00:00:00:00:02", IP: "198.51.100.10"},
				{Name: "same_source", MAC: "02:00:00:00:00:03", IP: "198.51.100.10", DirectSourceIPv4: "system", Target: TargetDirect},
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{Clients: slices.Clone(tt.clients)}
			cfg.Defaults()
			assertGroupLANValidation(t, cfg.Validate(), tt.want)
			assert.Equal(t, tt.clients, cfg.Clients, "clients changed")
		})
	}
}

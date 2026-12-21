package model

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSchemaAndDNSPolicy(t *testing.T) {
	for _, raw := range []string{"schema_version: 9", "{}\n---\n{}", "redacted: true"} {
		_, err := Parse([]byte(raw))
		require.Error(t, err, "accepted %s", raw)
	}
	c, err := Parse([]byte("{}"))
	require.NoError(t, err)
	require.Equal(t, 1, c.SchemaVersion)
	c.DNS.Route = "connection"
	c.DNS.Connection = "missing"
	c.DNS.Failure = "strict"
	require.ErrorContains(t, c.Validate(), "dns")
	c.DNS.Route = "direct"
	c.DNS.Connection = ""
	c.DNS.Upstreams = []string{"https://dns.google/dns-query"}
	require.Error(t, c.Validate(), "bootstrap missing accepted")
	c.DNS.Bootstrap = map[string]string{"dns.google": "8.8.8.8"}
	require.NoError(t, c.Validate())
}

func TestLegacyDNSFallbackValidation(t *testing.T) {
	cfg, err := Parse([]byte("{}"))
	require.NoError(t, err)
	require.Equal(t, "127.0.0.1:53", cfg.DNS.Fallback, "default legacy resolver")
	for _, fallback := range []string{"192.168.10.53:1", "[fd00::53]:65535", "[fe80::53%lan0]:53", "router.lan:53"} {
		cfg.DNS.Fallback = fallback
		assert.NoError(t, cfg.Validate(), "valid fallback %q", fallback)
	}
	for _, fallback := range []string{
		"192.168.10.53", ":53", "[invalid::host]:53", "192.168.10.53:0", "192.168.10.53:65536",
		"192.168.10.53:53extra", "192.168.10.53: 53", "PRIVATE_TOKEN\nresolver:53",
	} {
		cfg.DNS.Fallback = fallback
		err := cfg.Validate()
		if assert.ErrorContains(t, err, "dns.fallback", "invalid fallback %q", fallback) {
			assert.NotContains(t, err.Error(), "PRIVATE_TOKEN", "invalid fallback %q", fallback)
		}
	}
	cfg.DNS.Route = "direct"
	cfg.DNS.Upstreams = []string{"192.0.2.53"}
	assert.NoError(t, cfg.Validate(), "explicit DNS route must ignore unused legacy fallback")
}

func TestDNSRejectsHiddenDirect(t *testing.T) {
	c := &Config{Connections: []Connection{{ID: "hidden", Type: ConnSingBox, Outbound: map[string]any{"type": "direct"}}}}
	c.Defaults()
	c.DNS.Route = "connection"
	c.DNS.Connection = "hidden"
	c.DNS.Failure = "strict"
	c.DNS.Upstreams = []string{"https://1.1.1.1/dns-query"}
	require.Error(t, c.Validate(), "direct under arbitrary id accepted")
	c.Connections[0].Outbound = map[string]any{"type": "selector", "outbounds": []string{"direct"}}
	require.Error(t, c.Validate(), "selector with hidden direct accepted")
}

func TestDNSBypassSourcesValidation(t *testing.T) {
	c, err := Parse([]byte("dns: {bypass_sources: [192.168.31.53, 169.254.7.12, 203.0.113.31]}"))
	require.NoError(t, err)
	for _, invalid := range []string{
		"", " 192.168.31.53 ", "192.168.031.53", "192.168.31.0/24", "192.168.31.53/32",
		"192.168.31.53:53", "resolver.example", "2001:db8::53", "::ffff:192.168.31.53",
		"0.0.0.0", "127.0.0.1", "224.0.0.53", "255.255.255.255",
	} {
		t.Run(invalid, func(t *testing.T) {
			c.DNS.BypassSources = []string{"192.168.31.53", invalid}
			require.ErrorContains(t, c.Validate(), "dns.bypass_sources[1]: expected a unicast IPv4 address")
		})
	}
}

func TestValidateFeaturesReportsIndependentErrorsInOrder(t *testing.T) {
	c := &Config{}
	c.Defaults()
	c.SchemaVersion = 2
	c.DNS.Route, c.DNS.Connection, c.DNS.Failure = "connection", "vpn", "invalid"
	c.DNS.BypassSources = []string{"::1"}
	c.DNS.ClientIPUpstream = "https://192.0.2.1/dns-query"
	c.DNS.UDPFallback = "192.0.2.53:53"
	c.DNS.Upstreams = []string{"udp://resolver.example:53"}
	c.DNS.Bootstrap = map[string]string{"resolver.example": "not-an-address"}
	c.Connections = []Connection{
		{ID: "vpn", Type: ConnLink, Link: "socks5://192.0.2.2:1080", Fallback: "raw"},
		{ID: "raw", Type: ConnSingBox, Outbound: map[string]any{"type": "selector"}, Fallback: TargetDirect},
	}
	for i := range 8 {
		c.Filters.Sources = append(c.Filters.Sources, FilterSource{ID: fmt.Sprintf("list%d", i), URL: "https://lists.example/domains"})
	}
	c.Filters.Sources = append(c.Filters.Sources, FilterSource{ID: "list0", URL: "https://user@lists.example/domains"})
	c.Filters.Exceptions = []string{"localhost"}
	c.Groups = []Group{
		{Name: "rules", Target: TargetDirect, Preset: &Preset{ID: "catalog", Base: []string{""}}},
		{Name: "more-rules", Target: TargetDirect, Preset: &Preset{Version: "1"}},
	}

	want := `invalid configuration:
  schema_version: version 1 is supported, got 2
  dns.bypass_sources[0]: expected a unicast IPv4 address
  dns.client_ip_upstream: must match the sole upstream with route=direct
  dns.failure: expected strict or direct
  dns.udp_fallback: requires route=connection and failure=direct
  dns: routing through a connection requires DoH or DoT
  dns.bootstrap: IP required for resolver.example
  dns.bootstrap[resolver.example]: invalid IP
  dns.connection: raw type "selector" does not guarantee a tunnel
  dns: strict forbids direct in the connection chain
  filters: at most 8 sources
  filters: empty or duplicate id "list0"
  filters[list0]: HTTPS URL without a password is required
  filters.exceptions: domain required: localhost
  preset: id/version required
  preset.base: empty entry
  preset: id/version required`
	assert.EqualError(t, c.Validate(), want)
}

func TestValidateDNSFailureRequiresExplicitRoute(t *testing.T) {
	c := &Config{}
	c.Defaults()
	c.DNS.Failure = "strict"
	c.DNS.Fallback = "192.0.2.53" // No port; report both independent legacy DNS errors.
	want := "invalid configuration:\n  dns.route: select a route explicitly\n  dns.fallback: expected a host and numeric port 1\u201365535"
	assert.EqualError(t, c.Validate(), want)
}

func TestValidateDNSRouterCarrierRejectsAdditionalLAN(t *testing.T) {
	c := &Config{}
	c.Defaults()
	c.DNS.Route, c.DNS.Connection = "connection", "router-vpn"
	c.DNS.Upstreams = []string{"https://192.0.2.53/dns-query"}
	c.Connections = []Connection{{
		ID: "router-vpn", Type: ConnSingBox,
		Outbound: map[string]any{"type": "direct", "bind_interface": "vpn0"},
	}}
	require.NoError(t, c.Validate(), "standalone tunnel interface")
	c.LAN.AdditionalInterfaces = []string{"vpn0"}
	want := "invalid configuration:\n  dns.connection: interface \"vpn0\" is configured as LAN or WAN"
	assert.EqualError(t, c.Validate(), want, "carrier bound to a secondary LAN")
}

func TestValidateOpenWrtScopeReportsListenerAndActiveGroupErrorsInOrder(t *testing.T) {
	c := &Config{}
	c.Defaults()
	c.Intercept.TCPPort = 22 // The inclusive redirect range ends at the reserved DNS port.
	c.API.Listen = "127.0.0.1:15354"
	c.LAN.AdditionalInterfaces = []string{"work-vpn"}
	c.OpenWrtScope = &OpenWrtScope{
		Ingress: "unknown", Group: "work", DNSListen: "10.77.0.5:15354",
		DNSUpstream: "10.77.0.53", TCPPort: 53, ReplyMark: c.Intercept.FWMark | 12,
	}
	c.Groups = []Group{{
		Name: "work", Target: "carrier", Entries: []string{"Work.Example", "10.77.0.0/24", "172.16.0.0/11"},
		DisabledEntries: []string{"*.work.example"},
	}}
	c.Connections = []Connection{{
		ID: "carrier", Type: ConnSingBox,
		Outbound: map[string]any{"type": "direct", "bind_interface": "work-vpn"},
	}}

	want := `invalid configuration:
  openwrt_scope: requires tproxy interception
  intercept.tcp_port: choose a TCP redirect range that excludes port 53 while openwrt_scope is enabled
  openwrt_scope.ingress: expected a configured client interface other than loopback or WAN
  openwrt_scope.reply_mark: expected nonzero low 16 bits for the conntrack zone and a mark outside the TPROXY route
  openwrt_scope.tcp_port: port 53 is reserved for intercepted DNS
  openwrt_scope: listener port 53 is already used
  openwrt_scope: listener port 15354 is already used
  openwrt_scope.dns_upstream: expected udp:// with a private IPv4 resolver address
  openwrt_scope.group: destination 10.77.0.0/24 overlaps the scoped DNS listener address
  openwrt_scope.group: destination prefixes must be wholly within a private IPv4 range
  openwrt_scope.group: requires an active domain and private IPv4 prefix
  openwrt_scope.group: target must be an enabled standalone direct outbound bound to a separate tunnel interface, without fallback`
	assert.EqualError(t, c.Validate(), want)
}

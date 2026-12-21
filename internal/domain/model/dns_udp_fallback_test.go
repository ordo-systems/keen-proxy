package model

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const dnsUDPFallbackYAML = `
connections:
  - id: tunnel
    type: singbox
    outbound: {type: socks, server: 192.0.2.10, server_port: 1080}
dns:
  route: connection
  connection: tunnel
  failure: direct
  upstreams: ['https://192.0.2.53/dns-query']
`

func TestDNSUDPFallbackRoundTrip(t *testing.T) {
	tests := []struct {
		name string
		yaml string
		want string
	}{
		{"legacy", "dns: {fallback: 'router.lan:53'}\n", ""},
		{"missing", dnsUDPFallbackYAML, ""},
		{"empty", dnsUDPFallbackYAML + "  udp_fallback: ''\n", ""},
		{"IPv6", dnsUDPFallbackYAML + "  udp_fallback: '[fd00::53]:5353'\n", "[fd00::53]:5353"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := mustParseDNSUDPFallback(t, tt.yaml)
			require.Equal(t, tt.want, cfg.DNS.UDPFallback, "parsed fallback")
			yamlRaw, err := cfg.Marshal()
			require.NoError(t, err)
			assert.Equal(t, tt.want != "", bytes.Contains(yamlRaw, []byte("udp_fallback:")), "YAML udp_fallback presence")
			assert.Equal(t, tt.want, mustParseDNSUDPFallback(t, string(yamlRaw)).DNS.UDPFallback, "YAML round trip")
			jsonRaw, err := json.Marshal(cfg)
			require.NoError(t, err)
			assert.Equal(t, tt.want != "", bytes.Contains(jsonRaw, []byte(`"udp_fallback":`)), "JSON udp_fallback presence")
			var decoded Config
			dec := json.NewDecoder(bytes.NewReader(jsonRaw))
			dec.DisallowUnknownFields()
			require.NoError(t, dec.Decode(&decoded))
			assert.Equal(t, tt.want, decoded.DNS.UDPFallback, "JSON round trip")
		})
	}
}

func TestDNSUDPFallbackAddressValidation(t *testing.T) {
	cfg := mustParseDNSUDPFallback(t, dnsUDPFallbackYAML)
	for _, endpoint := range []string{"192.168.10.53:53", "[fd00::53]:65535", "192.0.2.54:1"} {
		cfg.DNS.UDPFallback = endpoint
		assert.NoError(t, cfg.ValidateDraft(), "valid fallback %q", endpoint)
	}
	for _, endpoint := range []string{
		"resolver.example:53", "udp://192.0.2.53:53", "192.0.2.53", "[192.0.2.53]:53", "fd00::53:53",
		" 192.0.2.53:53", "192.0.2.53:0", "192.0.2.53:65536", "192.0.2.53: DoNotEcho", "[fd00::53%lan0]:53",
		"[::ffff:192.0.2.53]:53", "127.1.2.3:53", "[::1]:53", "0.0.0.0:53", "[::]:53",
		"224.0.0.53:53", "[ff02::53]:53", "169.254.1.53:53", "[fe80::53]:53", "255.255.255.255:53",
	} {
		cfg.DNS.UDPFallback = endpoint
		err := cfg.ValidateDraft()
		if assert.ErrorContains(t, err, "dns.udp_fallback:", "invalid fallback %q", endpoint) {
			assert.NotContains(t, err.Error(), "DoNotEcho", "invalid fallback %q", endpoint)
		}
	}
}

func TestDNSUDPFallbackPolicy(t *testing.T) {
	tests := []struct {
		name, route, connection, failure string
	}{
		{"legacy", "", "", ""},
		{"direct", "direct", "", ""},
		{"direct with failure", "direct", "", "direct"},
		{"strict connection", "connection", "tunnel", "strict"},
		{"implicit strict connection", "connection", "tunnel", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := mustParseDNSUDPFallback(t, dnsUDPFallbackYAML)
			cfg.DNS.Route, cfg.DNS.Connection, cfg.DNS.Failure = tt.route, tt.connection, tt.failure
			require.NoError(t, cfg.Validate(), "valid baseline with fallback off")
			cfg.DNS.UDPFallback = "192.0.2.54:53"
			require.ErrorContains(t, cfg.Validate(), "dns.udp_fallback:", "enabled fallback in incompatible mode")
		})
	}
}

func TestDNSUDPFallbackListener(t *testing.T) {
	cfg := mustParseDNSUDPFallback(t, dnsUDPFallbackYAML)
	cfg.DNS.UDPFallback = "192.0.2.54:5354"
	require.NoError(t, cfg.Validate(), "wildcard listen does not establish a remote IP is local")
	for _, tt := range []struct{ listen, target string }{
		{"192.0.2.54:5354", "192.0.2.54:5354"},
		{"[::ffff:192.0.2.54]:5354", "192.0.2.54:5354"},
		{"[2001:db8:0:0::53]:5354", "[2001:db8::53]:5354"},
	} {
		cfg.DNS.Listen, cfg.DNS.UDPFallback = tt.listen, tt.target
		assert.ErrorContains(t, cfg.Validate(), "dns.udp_fallback:", "fallback targeting listener %q", tt.listen)
	}
}

func mustParseDNSUDPFallback(t *testing.T, raw string) *Config {
	t.Helper()
	cfg, err := Parse([]byte(raw))
	require.NoError(t, err)
	return cfg
}

func TestParseDNSFallbackLiteralOutputs(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		want        Upstream
		addr        string
	}{
		{"hostname", "Resolver.Example:5353", Upstream{Kind: "udp", Host: "Resolver.Example", Port: 5353}, "Resolver.Example:5353"},
		{"ipv4", "192.0.2.53:1053", Upstream{Kind: "udp", Host: "192.0.2.53", Port: 1053}, "192.0.2.53:1053"},
		{"ipv6", "[2001:0DB8::53]:15353", Upstream{Kind: "udp", Host: "2001:0DB8::53", Port: 15353}, "[2001:0DB8::53]:15353"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseDNSFallback(tc.input)
			require.NoError(t, err, "ParseDNSFallback(%q)", tc.input)
			require.Equal(t, tc.want, got, "ParseDNSFallback(%q)", tc.input)
			require.Equal(t, tc.addr, got.Addr(), "Addr()")
		})
	}
}

func TestValidateDNSDirectRouteRejectsRetainedConnection(t *testing.T) {
	cfg := &Config{
		DNS: DNS{
			Route:      "connection",
			Connection: "vpn",
			Upstreams:  []string{"https://192.0.2.53/dns-query"},
		},
		Connections: []Connection{{ID: "vpn", Type: ConnLink, Link: "socks5://192.0.2.10:1080"}},
	}
	cfg.Defaults()
	require.NoError(t, cfg.Validate(), "valid connection route")

	cfg.DNS.Route = "direct"
	const want = "invalid configuration:\n  dns.connection: only allowed with route=connection"
	assert.EqualError(t, cfg.Validate(), want, "direct route retaining its connection")
}

func TestDNSUDPFallbackListenerOwnershipAndPrecedence(t *testing.T) {
	const (
		policy   = "dns.udp_fallback: requires route=connection and failure=direct"
		endpoint = "dns.udp_fallback: expected a literal unicast IP and port 1–65535 (bracket IPv6)"
		listener = "dns.udp_fallback: must not target a configured DNS listener"
	)
	for _, tt := range []struct {
		name, fallback, listen, want string
		edit                         func(*Config)
		scoped                       bool
	}{
		{name: "disabled with incompatible policy", edit: func(c *Config) { c.DNS.Failure = "strict" }},
		{
			name: "policy before endpoint syntax and bootstrap", fallback: "resolver.example:53",
			edit: func(c *Config) {
				c.DNS.Route, c.DNS.Connection = "unknown", ""
				c.DNS.Upstreams = []string{"https://resolver.example/dns-query"}
			},
			want: "dns.route: expected direct or connection\n  " + policy + "\n  dns.bootstrap: IP required for resolver.example",
		},
		{
			name: "policy before listener collision", fallback: "192.0.2.54:5354", listen: "192.0.2.54:5354",
			edit: func(c *Config) { c.DNS.Failure = "strict" }, want: policy,
		},
		{name: "invalid port before listener collision", fallback: "192.0.2.54:0", listen: "192.0.2.54:0", want: endpoint},
		{name: "listener zone is ignored", fallback: "[2001:db8::54]:5354", listen: "[2001:db8::54%lab0]:5354", want: listener},
		{name: "ordinary listener different address", fallback: "192.0.2.54:5354", listen: "192.0.2.55:5354"},
		{name: "ordinary listener different port", fallback: "192.0.2.54:5354", listen: "192.0.2.54:5355"},
		{name: "wildcard listener is a runtime check", fallback: "192.0.2.54:5354", listen: "0.0.0.0:5354"},
		{name: "scoped listener alone owns target", fallback: "192.0.2.5:15354", scoped: true, want: listener},
		{name: "scoped listener different port", fallback: "192.0.2.5:15355", scoped: true},
		{
			name: "both listeners report one fallback collision", fallback: "192.0.2.5:15354",
			listen: "192.0.2.5:15354", scoped: true,
			want: listener + "\n  openwrt_scope: listener port 15354 is already used",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := mustParseDNSUDPFallback(t, dnsUDPFallbackYAML)
			if tt.scoped {
				cfg.LAN.Interface = "work-in"
				cfg.Intercept.Mode = InterceptTProxy
				cfg.Groups = []Group{{Name: "Work", Target: "work-vpn", Entries: []string{"work.example", "10.77.0.0/24"}}}
				cfg.Connections = append(cfg.Connections, Connection{
					ID: "work-vpn", Type: ConnSingBox, Outbound: map[string]any{"type": "direct", "bind_interface": "oc-work"},
				})
				cfg.OpenWrtScope = &OpenWrtScope{
					Ingress: "work-in", Group: "Work", DNSListen: "192.0.2.5:15354",
					DNSUpstream: "udp://10.77.0.53", TCPPort: 18082, ReplyMark: 12,
				}
			}
			if tt.edit != nil {
				tt.edit(cfg)
			}
			if tt.listen != "" {
				cfg.DNS.Listen = tt.listen
			}
			cfg.DNS.UDPFallback = tt.fallback

			err := cfg.Validate()
			if tt.want == "" {
				require.NoError(t, err)
			} else {
				require.EqualError(t, err, "invalid configuration:\n  "+tt.want)
			}
		})
	}
}

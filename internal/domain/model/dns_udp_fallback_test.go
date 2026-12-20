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

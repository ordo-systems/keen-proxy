package model

import (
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

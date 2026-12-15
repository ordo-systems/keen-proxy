package model

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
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
			if got := cfg.DNS.UDPFallback; got != tt.want {
				t.Fatalf("parsed fallback = %q, want %q", got, tt.want)
			}
			yamlRaw, err := cfg.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			if got := bytes.Contains(yamlRaw, []byte("udp_fallback:")); got != (tt.want != "") {
				t.Errorf("YAML udp_fallback presence = %t, want %t", got, tt.want != "")
			}
			if got := mustParseDNSUDPFallback(t, string(yamlRaw)).DNS.UDPFallback; got != tt.want {
				t.Errorf("YAML round trip = %q, want %q", got, tt.want)
			}
			jsonRaw, err := json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if got := bytes.Contains(jsonRaw, []byte(`"udp_fallback":`)); got != (tt.want != "") {
				t.Errorf("JSON udp_fallback presence = %t, want %t", got, tt.want != "")
			}
			var decoded Config
			dec := json.NewDecoder(bytes.NewReader(jsonRaw))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&decoded); err != nil {
				t.Fatal(err)
			}
			if got := decoded.DNS.UDPFallback; got != tt.want {
				t.Errorf("JSON round trip = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestDNSUDPFallbackAddressValidation(t *testing.T) {
	cfg := mustParseDNSUDPFallback(t, dnsUDPFallbackYAML)
	for _, endpoint := range []string{"192.168.10.53:53", "[fd00::53]:65535", "192.0.2.54:1"} {
		cfg.DNS.UDPFallback = endpoint
		if err := cfg.ValidateDraft(); err != nil {
			t.Errorf("valid fallback %q: %v", endpoint, err)
		}
	}
	for _, endpoint := range []string{
		"resolver.example:53", "udp://192.0.2.53:53", "192.0.2.53", "[192.0.2.53]:53", "fd00::53:53",
		" 192.0.2.53:53", "192.0.2.53:0", "192.0.2.53:65536", "192.0.2.53: DoNotEcho", "[fd00::53%lan0]:53",
		"[::ffff:192.0.2.53]:53", "127.1.2.3:53", "[::1]:53", "0.0.0.0:53", "[::]:53",
		"224.0.0.53:53", "[ff02::53]:53", "169.254.1.53:53", "[fe80::53]:53", "255.255.255.255:53",
	} {
		cfg.DNS.UDPFallback = endpoint
		if err := cfg.ValidateDraft(); err == nil || !strings.Contains(err.Error(), "dns.udp_fallback:") || strings.Contains(err.Error(), "DoNotEcho") {
			t.Errorf("invalid fallback %q: %v", endpoint, err)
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
			if err := cfg.Validate(); err != nil {
				t.Fatalf("valid baseline with fallback off: %v", err)
			}
			cfg.DNS.UDPFallback = "192.0.2.54:53"
			if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "dns.udp_fallback:") {
				t.Fatalf("enabled fallback in incompatible mode: %v", err)
			}
		})
	}
}

func TestDNSUDPFallbackListener(t *testing.T) {
	cfg := mustParseDNSUDPFallback(t, dnsUDPFallbackYAML)
	cfg.DNS.UDPFallback = "192.0.2.54:5354"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("wildcard listen does not establish a remote IP is local: %v", err)
	}
	for _, tt := range []struct{ listen, target string }{
		{"192.0.2.54:5354", "192.0.2.54:5354"},
		{"[::ffff:192.0.2.54]:5354", "192.0.2.54:5354"},
		{"[2001:db8:0:0::53]:5354", "[2001:db8::53]:5354"},
	} {
		cfg.DNS.Listen, cfg.DNS.UDPFallback = tt.listen, tt.target
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "dns.udp_fallback:") {
			t.Errorf("fallback targeting listener %q: %v", tt.listen, err)
		}
	}
}

func mustParseDNSUDPFallback(t *testing.T, raw string) *Config {
	t.Helper()
	cfg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

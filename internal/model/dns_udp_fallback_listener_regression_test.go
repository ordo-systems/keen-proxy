package model

import "testing"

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
				if err != nil {
					t.Fatalf("Validate() = %v, want no error", err)
				}
			} else if want := "invalid configuration:\n  " + tt.want; err == nil || err.Error() != want {
				t.Fatalf("Validate() = %v, want %q", err, want)
			}
		})
	}
}

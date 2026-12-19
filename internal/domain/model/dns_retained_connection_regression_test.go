package model

import "testing"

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
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid connection route: %v", err)
	}

	cfg.DNS.Route = "direct"
	const want = "invalid configuration:\n  dns.connection: only allowed with route=connection"
	if err := cfg.Validate(); err == nil || err.Error() != want {
		t.Errorf("direct route retaining its connection: Validate() = %v, want %q", err, want)
	}
}

package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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

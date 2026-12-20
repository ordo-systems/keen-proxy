package model

import (
	"testing"

	"github.com/stretchr/testify/require"
)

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

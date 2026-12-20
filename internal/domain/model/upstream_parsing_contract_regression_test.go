package model

import (
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseUpstreamTransportForms(t *testing.T) {
	tests := []struct {
		input string
		want  Upstream
	}{
		{"192.0.2.53", Upstream{Kind: UpstreamUDP, Host: "192.0.2.53", Port: 53}},
		{"2001:0DB8:0:0::53", Upstream{Kind: UpstreamUDP, Host: "2001:db8::53", Port: 53}},
		{"fe80:0::53%test-zone", Upstream{Kind: UpstreamUDP, Host: "fe80::53%test-zone", Port: 53}},
		{"UDP://Resolver.Example./ignored?x=y#frag", Upstream{Kind: UpstreamUDP, Host: "Resolver.Example.", Port: 53}},
		{"udp://192.0.2.53:00535", Upstream{Kind: UpstreamUDP, Host: "192.0.2.53", Port: 535}},
		{"tls://[fe80:0::53%25test-zone]/ignored", Upstream{Kind: UpstreamTLS, Host: "fe80:0::53%test-zone", Port: 853}},
		{"tls://resolver.example:0", Upstream{Kind: UpstreamTLS, Host: "resolver.example", Port: 0}},
		{"https://resolver.example:", Upstream{Kind: UpstreamHTTPS, Host: "resolver.example", Port: 443, Path: "/dns-query"}},
		{"https://resolver.example/", Upstream{Kind: UpstreamHTTPS, Host: "resolver.example", Port: 443, Path: "/"}},
		{"HTTPS://Resolver.Example:65535/resolver%2Fwire?x=y#frag", Upstream{Kind: UpstreamHTTPS, Host: "Resolver.Example", Port: 65535, Path: "/resolver/wire"}},
	}
	for _, tt := range tests {
		got, err := ParseUpstream(tt.input)
		assert.NoError(t, err, "ParseUpstream(%q)", tt.input)
		assert.Equal(t, tt.want, got, "ParseUpstream(%q)", tt.input)
	}
}

func TestParseUpstreamErrorPrecedence(t *testing.T) {
	tests := []struct {
		input string
		want  string
		cause error
	}{
		{"wire://:bad", `parse "wire://:bad": invalid port ":bad" after host`, nil},
		{"https://resolver.example/%zz", `parse "https://resolver.example/%zz": invalid URL escape "%zz"`, nil},
		{"wire://:65536", `unknown scheme "wire" (expected https, tls, or udp)`, nil},
		{"resolver.example", `unknown scheme "" (expected https, tls, or udp)`, nil},
		{" 192.0.2.53 ", `unknown scheme "" (expected https, tls, or udp)`, nil},
		{"https://:65536", `missing server address in "https://:65536"`, nil},
		{"tls:resolver.example", `missing server address in "tls:resolver.example"`, nil},
		{"udp://192.0.2.53:65536", `port "65536": strconv.ParseUint: parsing "65536": value out of range`, strconv.ErrRange},
	}
	for _, tt := range tests {
		got, err := ParseUpstream(tt.input)
		assert.Equal(t, Upstream{}, got, "ParseUpstream(%q)", tt.input)
		assert.EqualError(t, err, tt.want, "ParseUpstream(%q)", tt.input)
		if tt.cause != nil {
			assert.ErrorIs(t, err, tt.cause, "ParseUpstream(%q)", tt.input)
		}
	}
}

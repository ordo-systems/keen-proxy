package model

import (
	"strings"
	"testing"
)

func TestDNSClientIPUpstream(t *testing.T) {
	const local = "https://adguard.example:8443/dns-query"
	const literal = "https://127.0.0.1/dns-query"
	const public = "https://192.0.2.53/dns-query"
	for _, tc := range []struct {
		name, route, target string
		upstreams           []string
		pins                map[string]string
		valid               bool
	}{
		{"default off", "direct", "", []string{public}, nil, true},
		{"loopback literal", "direct", literal, []string{literal}, nil, true},
		{"default DoH path", "direct", "https://127.0.0.1", []string{"https://127.0.0.1"}, nil, true},
		{"custom plain path", "direct", "https://127.0.0.1/local/dns-query", []string{"https://127.0.0.1/local/dns-query"}, nil, true},
		{"literal path brackets", "direct", "https://127.0.0.1/local/dns[1]", []string{"https://127.0.0.1/local/dns[1]"}, nil, true},
		{"bracketed IPv4", "direct", "https://[127.0.0.1]", []string{"https://[127.0.0.1]"}, nil, false},
		{"encoded slash", "direct", "https://127.0.0.1/local%2Fdns-query", []string{"https://127.0.0.1/local%2Fdns-query"}, nil, false},
		{"encoded query delimiter", "direct", "https://127.0.0.1/dns-query%3Fother", []string{"https://127.0.0.1/dns-query%3Fother"}, nil, false},
		{"loopback hostname pin", "direct", local, []string{local}, map[string]string{"adguard.example": "127.0.0.1"}, true},
		{"loopback IPv6 pin", "direct", local, []string{local}, map[string]string{"adguard.example": "::1"}, true},
		{"no hostname pin", "direct", local, []string{local}, nil, false},
		{"external IPv4 literal", "direct", public, []string{public}, nil, true},
		{"external IPv6 pin", "direct", local, []string{local}, map[string]string{"adguard.example": "2001:db8::53"}, true},
		{"literal overridden to external", "direct", literal, []string{literal}, map[string]string{"127.0.0.1": "192.0.2.53"}, true},
		{"unspecified pin", "direct", local, []string{local}, map[string]string{"adguard.example": "0.0.0.0"}, false},
		{"multicast pin", "direct", local, []string{local}, map[string]string{"adguard.example": "ff02::1"}, false},
		{"link-local pin", "direct", local, []string{local}, map[string]string{"adguard.example": "fe80::1"}, false},
		{"scoped URL with unscoped pin", "direct", "https://[fe80::53%25eth0]/dns-query", []string{"https://[fe80::53%25eth0]/dns-query"}, map[string]string{"fe80::53%eth0": "2001:db8::53"}, false},
		{"broadcast pin", "direct", local, []string{local}, map[string]string{"adguard.example": "255.255.255.255"}, false},
		{"legacy fallback", "", literal, []string{literal}, nil, false},
		{"DNS tunnel", "connection", literal, []string{literal}, nil, false},
		{"alternative resolver", "direct", literal, []string{literal, public}, nil, false},
		{"endpoint edited", "direct", literal, []string{"https://127.0.0.1:8443"}, nil, false},
		{"plain DNS", "direct", "127.0.0.1", []string{"127.0.0.1"}, nil, false},
		{"DoT", "direct", "tls://127.0.0.1", []string{"tls://127.0.0.1"}, nil, false},
		{"credentials", "direct", "https://token@127.0.0.1", []string{"https://token@127.0.0.1"}, nil, false},
		{"query", "direct", literal + "?", []string{literal + "?"}, nil, false},
		{"fragment", "direct", literal + "#", []string{literal + "#"}, nil, false},
		{"port zero", "direct", "https://127.0.0.1:0", []string{"https://127.0.0.1:0"}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Config{}
			c.Defaults()
			c.DNS.Route, c.DNS.ClientIPUpstream = tc.route, tc.target
			c.DNS.Upstreams, c.DNS.Bootstrap = tc.upstreams, tc.pins
			err := c.Validate()
			if tc.valid && err != nil || !tc.valid && (err == nil || !strings.Contains(err.Error(), "dns.client_ip_upstream:")) {
				t.Fatalf("Validate = %v, valid = %v", err, tc.valid)
			}
		})
	}
}

package model

import "testing"

func TestDNSClientIPEndpointValidation(t *testing.T) {
	const literal = "https://192.0.2.53/dns-query"
	const hostname = "https://resolver.example/dns-query"
	const invalid = "\n  dns.client_ip_upstream: requires an HTTPS URL with a unicast IP or bootstrap pin, a plain path, and no credentials, query, or fragment"
	const mismatch = "\n  dns.client_ip_upstream: must match the sole upstream with route=direct"
	const badLiteralPin = "\n  dns.bootstrap[192.0.2.53]: invalid IP"

	for _, tc := range []struct {
		name, endpoint, upstream string
		pins                     map[string]string
		diagnostics              string
	}{
		{"bracketed IPv6", "https://[2001:db8::53]:65535/dns-query", "", nil, ""},
		{"mapped loopback", "https://[::ffff:127.0.0.1]/dns-query", "", nil, ""},
		{"mapped multicast is not unicast", "https://[::ffff:224.0.0.1]/dns-query", "", nil, invalid},
		{"zone on the effective pin", hostname, "", map[string]string{"resolver.example": "2001:db8::53%testzone"}, invalid},
		{"literal is replaced by a non-unicast pin", literal, "", map[string]string{"192.0.2.53": "224.0.0.1"}, invalid},
		{"empty pin leaves a literal usable", literal, "", map[string]string{"192.0.2.53": ""}, badLiteralPin},
		{"malformed pin replaces a literal", literal, "", map[string]string{"192.0.2.53": "invalid"}, invalid + badLiteralPin},
		{"mismatch takes priority over endpoint and pin errors", literal + "?", literal, map[string]string{"192.0.2.53": "invalid"}, mismatch + badLiteralPin},
		{"endpoint diagnostic precedes upstream syntax", "https://192.0.2.53:65536/dns-query", "", nil, invalid + "\n  dns.upstreams[0]: port \"65536\": strconv.ParseUint: parsing \"65536\": value out of range"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var c Config
			c.Defaults()
			c.DNS.Route, c.DNS.ClientIPUpstream, c.DNS.Bootstrap = "direct", tc.endpoint, tc.pins
			upstream := tc.upstream
			if upstream == "" {
				upstream = tc.endpoint
			}
			c.DNS.Upstreams = []string{upstream}

			err := c.Validate()
			if tc.diagnostics == "" {
				if err != nil {
					t.Fatalf("Validate() = %v, want success", err)
				}
				return
			}
			if want := "invalid configuration:" + tc.diagnostics; err == nil || err.Error() != want {
				t.Fatalf("Validate() = %v, want %s", err, want)
			}
		})
	}
}

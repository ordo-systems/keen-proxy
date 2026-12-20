package model

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseEntryPrecedenceAndDiagnostics(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want Entry
		err  string
	}{
		{name: "comment only", raw: " \t# country: US", err: "empty entry"},
		{name: "legacy geoip", raw: " GEOIP:US # note", err: `"GEOIP:US": countries must be set in a separate group (countries), not as an entry`},
		{name: "legacy negated geoip", raw: "!GeoIP: US", err: `"!GeoIP: US": countries must be set in a separate group (countries), not as an entry`},
		{name: "legacy country", raw: "Country:US", err: `"Country:US": countries must be set in a separate group (countries), not as an entry`},
		{name: "country label", raw: "Country", want: Entry{Kind: EntryDomain, Domain: "country"}},
		{name: "address before domain", raw: " 192.0.2.7 # note", want: Entry{Kind: EntryPrefix, Prefix: netip.MustParsePrefix("192.0.2.7/32")}},
		{name: "masked network", raw: "2001:db8::7/64", want: Entry{Kind: EntryPrefix, Prefix: netip.MustParsePrefix("2001:db8::/64")}},
		{name: "decorated address is domain", raw: "*.192.0.2.7.", want: Entry{Kind: EntryDomain, Domain: "192.0.2.7"}},
		{name: "legacy star on dotted domain", raw: "*Example.Test", want: Entry{Kind: EntryDomain, Domain: "example.test"}},
		{name: "star on single label", raw: " *RU # note", err: `not a domain, IP, or subnet: "*RU"`},
		{name: "wildcard and IDNA", raw: " *.EXAMPLE\u3002b\u00fccher. # note", want: Entry{Kind: EntryDomain, Domain: "example.xn--bcher-kva"}},
		{name: "numeric label with IDNA edge dot", raw: "\uff11\uff10\u3002", err: "not a domain, IP, or subnet: \"\uff11\uff10\u3002\""},
		{name: "separate numeric labels", raw: "1\u30022", want: Entry{Kind: EntryDomain, Domain: "1.2"}},
		{name: "invalid IDNA in dotted name", raw: "bad_name.test", err: `not a domain, IP, or subnet: "bad_name.test"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseEntry(tc.raw)
			assert.Equal(t, tc.want, got, "ParseEntry(%q)", tc.raw)
			if tc.err == "" {
				assert.NoError(t, err, "ParseEntry(%q)", tc.raw)
			} else {
				assert.EqualError(t, err, tc.err, "ParseEntry(%q)", tc.raw)
			}
		})
	}
}

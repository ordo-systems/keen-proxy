package model

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLocalDNSLookup(t *testing.T) {
	c, err := Parse([]byte(`dns:
  records:
    - {name: "*.home.arpa", ip: 192.168.1.10}
    - {name: "*.lab.home.arpa", ip: 192.168.1.20}
    - {name: NAS.Home.Arpa., ip: 192.168.1.30}
    - {name: lab.home.arpa, ip: 192.168.1.40}
    - {name: "*.\u0434\u043e\u043c", ip: 203.0.113.9}
    - {name: printer, ip: 169.254.1.2}
`))
	require.NoError(t, err)
	l := c.DNS.LocalDNS()
	for name, want := range map[string]string{
		"app.home.arpa.":     "192.168.1.10",
		"a.b.home.arpa":      "192.168.1.10",
		"nas.HOME.arpa.":     "192.168.1.30", // exact beats wildcard
		"x.nas.home.arpa":    "192.168.1.10", // an exact record covers no subdomains
		"lab.home.arpa":      "192.168.1.40",
		"a.lab.home.arpa":    "192.168.1.20", // longest suffix wins
		"a.b.lab.home.arpa":  "192.168.1.20",
		"nas.xn--d1aqf.":     "203.0.113.9",
		"printer.":           "169.254.1.2",
		"home.arpa":          "", // a wildcard does not cover its own suffix
		"evilhome.arpa":      "",
		"app.home.arpa.test": "",
		"arpa":               "",
		`nas\.home.arpa.`:    "", // the escaped dot belongs to the "nas.home" label
		`a.nas\.home.arpa.`:  "",
		`a\.b.home.arpa.`:    "192.168.1.10",
		"":                   "",
	} {
		ip, ok := l.Lookup(name)
		require.Equal(t, want != "", ok, name)
		if ok {
			require.Equal(t, want, ip.String(), name)
		}
	}
	_, ok := DNS{}.LocalDNS().Lookup("nas.home.arpa")
	require.False(t, ok)
}

func TestDNSRecordsValidation(t *testing.T) {
	long := strings.Repeat("a23456789.", 25) + "ab" // 252 characters
	for _, name := range []string{
		"", ".", "*", "*.", "*nas.home.arpa", "nas.*.home.arpa", "*.*.home.arpa", ".home.arpa", "*..home.arpa",
		"nas..home.arpa", "-nas.home.arpa", "nas_1.home.arpa", "nas home.arpa", " nas.home.arpa", "nas.home.arpa..",
		"nas.home.arpa # comment", "https://nas.home.arpa", "192.168.1.1", "nas.1", "*.1", "::1",
		strings.Repeat("a", 64) + ".home.arpa", "*." + long, "a." + long,
	} {
		c := &Config{DNS: DNS{Records: []DNSRecord{{"ok.home.arpa", "192.168.1.10"}, {name, "192.168.1.11"}}}}
		c.Defaults()
		require.ErrorContains(t, c.Validate(), "dns.records[1].name: expected a DNS name or *.suffix", name)
	}
	for _, ip := range []string{"", "nas", "192.168.1.0/24", " 192.168.1.1", "192.168.01.1", "::1", "2001:db8::1",
		"::ffff:192.168.1.1", "0.0.0.0", "127.0.0.1", "224.0.0.1", "255.255.255.255"} {
		c := &Config{DNS: DNS{Records: []DNSRecord{{"ok.home.arpa", ip}}}}
		c.Defaults()
		require.ErrorContains(t, c.Validate(), "dns.records[0].ip: expected a unicast IPv4 address", ip)
	}
	for _, pair := range [][2]string{
		{"nas.home.arpa", "NAS.home.arpa."}, {"*.home.arpa", "*.HOME.arpa."}, {"\u0434\u043e\u043c", "xn--d1aqf"},
	} {
		c := &Config{DNS: DNS{Records: []DNSRecord{{pair[0], "192.168.1.10"}, {pair[1], "192.168.1.10"}}}}
		c.Defaults()
		require.ErrorContains(t, c.Validate(), "dns.records[1].name: duplicates dns.records[0]")
	}
	c := &Config{DNS: DNS{Records: []DNSRecord{{"home.arpa", "192.168.1.10"}, {"*.home.arpa", "192.168.1.10"}, {long, "192.168.1.10"}}}}
	c.Defaults()
	require.NoError(t, c.Validate())
}

func TestDNSRecordsStayOutsideActiveFakeIPPool(t *testing.T) {
	const conflict = "dns.records[1].ip: reserved FakeIP range overlaps a protected destination"
	config := func(ip string, active bool) *Config {
		c := &Config{
			Intercept: Intercept{Mode: InterceptTProxy},
			DNS:       DNS{Records: []DNSRecord{{"nas.home.arpa", "192.168.1.10"}, {"lab.home.arpa", ip}}},
			Groups:    []Group{{Name: "Work", Target: TargetDirect, FakeIP: active, Entries: []string{"work.example"}}},
		}
		c.Defaults()
		return c
	}
	for _, ip := range []string{"198.18.0.0", "198.18.0.2", "198.19.255.255"} {
		c := config(ip, false)
		require.NoError(t, c.Validate(), ip)
		c.Groups[0].FakeIP = true // enabling FakeIP exposes an existing record
		require.ErrorContains(t, c.Validate(), conflict, ip)
		c.Groups[0].Disabled = true
		require.NoError(t, c.Validate(), "an inactive group reserves nothing")
	}
	for _, ip := range []string{"198.17.255.255", "198.20.0.0"} {
		require.NoError(t, config(ip, true).Validate(), ip)
	}
}

func TestNewLocalDNSOverridesBase(t *testing.T) {
	base := []DNSRecord{
		{Name: "nas.home.arpa", IP: "192.168.1.10"},
		{Name: "printer.home.arpa", IP: "192.168.1.20"},
		{Name: "*.home.arpa", IP: "192.168.1.30"},
	}
	overrides := []DNSRecord{
		{Name: "NAS.home.arpa.", IP: "192.168.1.99"},
		{Name: "*.home.arpa", IP: "192.168.1.88"},
	}
	l := NewLocalDNS(base, overrides)

	ip, ok := l.Lookup("nas.home.arpa")
	require.True(t, ok)
	require.Equal(t, "192.168.1.99", ip.String(), "manual exact record must override base")

	ip, ok = l.Lookup("printer.home.arpa")
	require.True(t, ok)
	require.Equal(t, "192.168.1.20", ip.String(), "non-colliding base record must be kept")

	ip, ok = l.Lookup("other.home.arpa")
	require.True(t, ok)
	require.Equal(t, "192.168.1.88", ip.String(), "manual wildcard must override base wildcard")
}

func TestFilterImportedDNSRecords(t *testing.T) {
	raw := []DNSRecord{
		{Name: "Router.Home.Arpa.", IP: "192.168.1.1"},
		{Name: "router.home.arpa", IP: "192.168.1.2"}, // duplicate: first valid wins
		{Name: "v6only.home.arpa", IP: "2001:db8::1"},
		{Name: "loopback.home.arpa", IP: "127.0.0.1"},
		{Name: "*.home.arpa", IP: "192.168.1.10"},     // wildcard rejected
		{Name: "bad_name.home.arpa", IP: "192.168.1.11"},
		{Name: "pool.home.arpa", IP: "198.18.0.5"},    // inside FakeIP pool
		{Name: "dual.home.arpa", IP: "fd00::1"},       // invalid IPv4 skipped
		{Name: "dual.home.arpa", IP: "192.168.1.50"},  // first valid IPv4 wins
		{Name: "\u0434\u043e\u043c.home.arpa", IP: "169.254.1.2"},
	}

	gotNoFakeIP := FilterImportedDNSRecords(raw, false)
	require.Equal(t, []DNSRecord{
		{Name: "router.home.arpa", IP: "192.168.1.1"},
		{Name: "pool.home.arpa", IP: "198.18.0.5"},
		{Name: "dual.home.arpa", IP: "192.168.1.50"},
		{Name: "xn--d1aqf.home.arpa", IP: "169.254.1.2"},
	}, gotNoFakeIP)

	gotWithFakeIP := FilterImportedDNSRecords(raw, true)
	require.Equal(t, []DNSRecord{
		{Name: "router.home.arpa", IP: "192.168.1.1"},
		{Name: "dual.home.arpa", IP: "192.168.1.50"},
		{Name: "xn--d1aqf.home.arpa", IP: "169.254.1.2"},
	}, gotWithFakeIP)

	empty := FilterImportedDNSRecords(nil, false)
	require.NotNil(t, empty)
	require.Empty(t, empty)
}

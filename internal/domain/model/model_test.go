package model

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const validYAML = `
lan:
  interface: br0
  wan: eth3
dns:
  upstreams: ["https://1.1.1.1/dns-query", "77.88.8.8"]
intercept:
  mode: tproxy
connections:
  - id: fi
    name: Finland
    type: wireguard
    wireguard:
      private_key: cHJpdmF0ZQ==
      address: ["10.13.13.2/32"]
      peer:
        endpoint: 203.0.113.10:42820
        public_key: cHVibGlj
groups:
  - name: Foreign
    target: fi
    entries: ["youtube.com", "*.googlevideo.com", "149.154.160.0/20"]
  - name: Ads
    target: block
    entries: ["ads.example.com"]
networks:
  - name: Home
    cidr: 192.168.7.0/24
    mode: split
    target: fi
clients:
  - name: Phone
    mac: 02:00:00:00:00:10
    mode: full
    target: fi
`

func TestParseValid(t *testing.T) {
	c, err := Parse([]byte(validYAML))
	require.NoError(t, err)
	require.NotZero(t, c.Intercept.TCPPort, "defaults not populated: %+v", c.Intercept)
	require.NotEmpty(t, c.DNS.Listen, "defaults not populated: %+v", c.Intercept)
}

func TestTCPRedirectRangeConflictsWithOrdinaryListeners(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*Config)
		want string
	}{
		{"DNS range start", func(c *Config) { c.DNS.Listen = "127.0.0.1:30100" }, "dns.listen"},
		{"API range end", func(c *Config) { c.API.Listen = "0.0.0.0:30131" }, "api.listen"},
		{"dual-stack API", func(c *Config) { c.API.Listen = "[::]:30130" }, "api.listen"},
		{"IPv6-only API", func(c *Config) { c.API.Listen = "[::1]:30130" }, ""},
		{"adjacent listeners", func(c *Config) {
			c.DNS.Listen = "127.0.0.1:30099"
			c.API.Listen = "127.0.0.1:30132"
		}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{}
			cfg.Defaults()
			cfg.Intercept.TCPPort = 30100
			tc.edit(cfg)
			err := cfg.Validate()
			if tc.want == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.want)
			}
		})
	}
}

func TestTCPRedirectRangeDoesNotOverlapEncryptedDNSGuard(t *testing.T) {
	cfg := &Config{}
	cfg.Defaults()
	cfg.Intercept.TCPPort = 822 // inclusive end is 853
	cfg.DNS.BlockEncrypted = true
	require.ErrorContains(t, cfg.Validate(), "intercept.tcp_port", "want conflict reported for TCP redirect range and the encrypted DNS guard")
	cfg.DNS.BlockEncrypted = false
	require.NoError(t, cfg.Validate(), "range should be allowed with the encrypted DNS guard disabled")
}

func TestFailoverProbeURLPort(t *testing.T) {
	for _, tt := range []struct {
		addr string
		port uint16
	}{
		{"http://example.test", 80},
		{"https://example.test", 443},
		{"https://[2001:db8::1]:65535", 65535},
		{"http://example.test:1", 1},
		{"http://example.test:0", 0},
		{"http://example.test:", 80},
		{"http://example.test:65536", 0},
		{"http://example.test:invalid", 0},
	} {
		t.Run(tt.addr, func(t *testing.T) {
			const secret = "demo-query-token"
			raw := tt.addr + "/probe?token=" + secret
			_, got, err := ParseProbeURL(raw)
			require.Equal(t, tt.port, got)
			if tt.port != 0 {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
			_, err = Parse([]byte(validYAML + "\nfailover:\n  url: " + fmt.Sprintf("%q", raw)))
			if tt.port != 0 {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				require.NotContains(t, err.Error(), secret)
			}
		})
	}
}

func TestLANRejectsInvalidIngressBeforeCompilation(t *testing.T) {
	for _, tc := range []struct{ config, field string }{
		{`lan: {interface: "br0,br1"}`, "lan.interface"},
		{`lan: {interface: "br0, br1"}`, "lan.interface"},
		{`lan: {additional_interfaces: ["br+"]}`, "lan.additional_interfaces[0]"},
		{`lan: {additional_interfaces: ["br*"]}`, "lan.additional_interfaces[0]"},
		{`lan: {additional_interfaces: ["br?"]}`, "lan.additional_interfaces[0]"},
		{`lan: {additional_interfaces: [123, br1]}`, "lan.additional_interfaces[0]"},
		{`lan: {additional_interfaces: [br1, null]}`, "lan.additional_interfaces[1]"},
		{`lan: {additional_interfaces: ["-eth0"]}`, "lan.additional_interfaces[0]"},
		{`lan: {additional_interfaces: ["abcdefghijklmnop"]}`, "lan.additional_interfaces[0]"},
		{`lan: {additional_interfaces: [br0]}`, "duplicate interface"},
		{`lan: {additional_interfaces: [br1, br1]}`, "duplicate interface"},
		{`lan: {additional_interfaces: [lo]}`, "loopback"},
		{`lan: {interface: lo, additional_interfaces: [br1]}`, "loopback"},
		{`lan: {interface: lo, wan: lo}`, "loopback"},
		{`lan: {wan: eth3, additional_interfaces: [eth3]}`, "configured WAN"},
		{"lan: {additional_interfaces: [br1]}\ndns: {listen: '127.0.0.1:5354'}", "dns.listen"},
	} {
		t.Run(tc.config, func(t *testing.T) {
			_, err := Parse([]byte(tc.config))
			require.ErrorContains(t, err, tc.field, "configuration should be rejected at %s", tc.field)
		})
	}
	// The historical single-ingress loopback setup remains loadable.
	_, err := Parse([]byte(`lan: {interface: lo}`))
	require.NoError(t, err, "legacy loopback ingress must load")
	_, err = Parse([]byte(`lan: {interface: "guest~lab", additional_interfaces: [br-lan.30, nwg0, "123", "lan+guest"]}`))
	require.NoError(t, err, "literal names must not require installed links")
}

func TestMultiLANRejectsOversizedFirewallPlan(t *testing.T) {
	var cfg Config
	cfg.Defaults()
	for i := 1; i <= 64; i++ {
		cfg.LAN.AdditionalInterfaces = append(cfg.LAN.AdditionalInterfaces, fmt.Sprintf("guest%d", i))
		cfg.DNS.BypassSources = append(cfg.DNS.BypassSources, fmt.Sprintf("198.51.100.%d", i))
	}
	require.NoError(t, cfg.Validate(), "configuration still fits the rule budget")
	for i := 65; i <= 128; i++ {
		cfg.DNS.BypassSources = append(cfg.DNS.BypassSources, fmt.Sprintf("198.51.100.%d", i))
	}
	require.ErrorContains(t, cfg.Validate(), "firewall rule budget", "oversized rule expansion should be rejected")
	cfg.LAN.AdditionalInterfaces = nil
	require.NoError(t, cfg.Validate(), "unchanged single-interface configuration")
}

func TestMultiLANReservesScopedBypassBeforeNeighborDiscovery(t *testing.T) {
	var cfg Config
	cfg.Defaults()
	cfg.Intercept.Mode = InterceptTProxy
	cfg.DNS.BlockEncrypted = false
	cfg.LAN.AdditionalInterfaces = []string{"guest"}
	for i := range 2559 {
		cfg.Networks = append(cfg.Networks, Network{CIDR: fmt.Sprintf("10.%d.%d.0/24", i/256, i%256), Mode: ModeSplit})
	}
	cfg.Clients = []Client{{MAC: "02:00:00:00:00:01", Mode: ModeSplit}}
	rule := InterceptionBypass{Name: "Office", Enabled: true, Protocols: []string{"tcp"}}
	for i := range 32 {
		rule.Sources = append(rule.Sources, fmt.Sprintf("192.168.7.%d", i+1))
		rule.Destinations = append(rule.Destinations, fmt.Sprintf("203.0.113.%d", i+1))
	}
	cfg.InterceptionBypass = []InterceptionBypass{rule}
	require.NoError(t, cfg.Validate(), "unscoped returns do not use the interface budget")
	cfg.InterceptionBypass[0].Interface = "guest"
	require.ErrorContains(t, cfg.Validate(), "firewall rule budget", "scoped returns left no room for the discovered client")
}

func TestValidateLANSourceAddresses(t *testing.T) {
	for _, tc := range []struct {
		name, cidr, ip string
		badCIDR, badIP bool
	}{
		{name: "IPv4", cidr: "192.168.7.10/24", ip: "192.168.7.10"},
		{name: "discovered client", cidr: "0.0.0.0/0"},
		{name: "IPv6", cidr: "2001:db8::/32", ip: "2001:db8::1", badCIDR: true, badIP: true},
		{name: "zoned IPv6", cidr: "fe80::%eth0/64", ip: "fe80::1%eth0", badCIDR: true, badIP: true},
		{name: "mapped IPv6", cidr: "::ffff:192.168.7.0/120", ip: "::ffff:192.168.7.10", badCIDR: true, badIP: true},
		{name: "wrong forms", cidr: "192.168.7.0", ip: "192.168.7.10/32", badCIDR: true, badIP: true},
		{name: "invalid prefix length", cidr: "192.168.7.0/33", badCIDR: true},
		{name: "leading zero in prefix length", cidr: "192.168.7.0/024", badCIDR: true},
		{name: "positive sign in prefix length", cidr: "192.168.7.0/+24", badCIDR: true},
		{name: "negative sign in prefix length", cidr: "192.168.7.0/-0", badCIDR: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Parse([]byte(validYAML))
			require.NoError(t, err)
			cfg.Networks[0].CIDR = tc.cidr
			cfg.Clients[0].IP = tc.ip
			// Destination entries and DNS upstreams are not LAN source addresses.
			cfg.Groups[0].Entries = append(cfg.Groups[0].Entries, "2001:db8::/32")
			cfg.DNS.Upstreams = append(cfg.DNS.Upstreams, "2001:db8::53")
			err = cfg.Validate()
			if !tc.badCIDR && !tc.badIP {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			if tc.badCIDR {
				require.ErrorContains(t, err, "networks[0].cidr: expected an IPv4 CIDR")
			} else {
				require.NotContains(t, err.Error(), "networks[0].cidr: expected an IPv4 CIDR")
			}
			if tc.badIP {
				require.ErrorContains(t, err, "clients[0].ip: expected an IPv4 address")
			} else {
				require.NotContains(t, err.Error(), "clients[0].ip: expected an IPv4 address")
			}
		})
	}
}

func TestValidateCollectsAllErrors(t *testing.T) {
	bad := strings.NewReplacer(
		"target: fi\n    entries", "target: nope\n    entries",
		"mac: 02:00:00:00:00:10", "mac: zz",
		"mode: tproxy", "mode: magic",
	).Replace(validYAML)
	_, err := Parse([]byte(bad))
	require.Error(t, err)
	for _, want := range []string{`unknown target "nope"`, "mac:", `unknown mode "magic"`} {
		assert.ErrorContains(t, err, want)
	}
}

func TestUnknownFieldRejected(t *testing.T) {
	_, err := Parse([]byte(validYAML + "\nfoo: 1\n"))
	require.ErrorContains(t, err, "foo", "unknown field must be rejected")
}

func TestParseEntry(t *testing.T) {
	cases := []struct {
		in     string
		kind   EntryKind
		domain string
		prefix string
	}{
		{"Example.COM", EntryDomain, "example.com", ""},
		{"*.example.com", EntryDomain, "example.com", ""},
		{".example.com.", EntryDomain, "example.com", ""},
		{"*.RU", EntryDomain, "ru", ""},
		{".ru.", EntryDomain, "ru", ""},
		{"ru", EntryDomain, "ru", ""},
		{"*.\u0440\u0444", EntryDomain, "xn--p1ai", ""},
		{"*.3com", EntryDomain, "3com", ""},
		{"010.0.0.1", EntryDomain, "010.0.0.1", ""},
		{"\u043f\u0440\u0438\u043c\u0435\u0440.\u0440\u0444", EntryDomain, "xn--e1afmkfd.xn--p1ai", ""},
		{"1.2.3.4", EntryPrefix, "", "1.2.3.4/32"},
		{"10.1.2.3/8", EntryPrefix, "", "10.0.0.0/8"},
		{"2001:db8::1", EntryPrefix, "", "2001:db8::1/128"},
		{"example.com # comment", EntryDomain, "example.com", ""},
	}
	for _, c := range cases {
		e, err := ParseEntry(c.in)
		if !assert.NoError(t, err, "%q", c.in) {
			continue
		}
		assert.Equal(t, c.kind, e.Kind, "%q", c.in)
		assert.Equal(t, c.domain, e.Domain, "%q", c.in)
		if c.prefix != "" {
			assert.Equal(t, c.prefix, e.Prefix.String(), "%q", c.in)
		}
	}
	for _, bad := range []string{"", "*.", "*ru", "-ru", "ru-", "r_u", "10", ".1234", "*.10.", "\uff11\uff10", "\uff11\uff10\u3002", "\u300210", strings.Repeat("a", 64), "# only comment", "http://x"} {
		_, err := ParseEntry(bad)
		assert.Error(t, err, "%q must fail", bad)
	}
}

func TestParseUpstream(t *testing.T) {
	cases := map[string]Upstream{
		"https://1.1.1.1/dns-query": {UpstreamHTTPS, "1.1.1.1", 443, "/dns-query"},
		"https://dns.google":        {UpstreamHTTPS, "dns.google", 443, "/dns-query"},
		"tls://9.9.9.9":             {UpstreamTLS, "9.9.9.9", 853, ""},
		"udp://77.88.8.8:5353":      {UpstreamUDP, "77.88.8.8", 5353, ""},
		"8.8.8.8":                   {UpstreamUDP, "8.8.8.8", 53, ""},
	}
	for in, want := range cases {
		got, err := ParseUpstream(in)
		assert.NoError(t, err, "%q", in)
		assert.Equal(t, want, got, "%q", in)
	}
	_, err := ParseUpstream("ftp://x")
	assert.Error(t, err, "ftp:// must fail")
}

func TestCountryGroup(t *testing.T) {
	base := "lan: {interface: br0}\ndns: {upstreams: [\"1.1.1.1\"]}\ngroups:\n"
	_, err := Parse([]byte(base + "  - {name: g, target: direct, countries: [RU, BY], except: true}\n"))
	require.NoError(t, err)
	for _, bad := range []string{
		"  - {name: g, target: direct, entries: [a.com], countries: [RU]}\n",
		"  - {name: g, target: direct, countries: [rus]}\n",
		"  - {name: g, target: direct, entries: [\"!geoip:ru\"]}\n",
	} {
		_, err := Parse([]byte(base + bad))
		assert.Error(t, err, "%q must fail", bad)
	}
}

func TestDNSFilterExceptionsRequireDottedDomains(t *testing.T) {
	base := "lan: {interface: br0}\ndns: {upstreams: [\"1.1.1.1\"]}\n"
	_, err := Parse([]byte(base + "filters: {exceptions: [example.x]}\n"))
	require.NoError(t, err)
	_, err = Parse([]byte(base + "filters: {exceptions: [x]}\n"))
	require.ErrorContains(t, err, "filters.exceptions: domain required", "single-label DNS filter exception")
}

func TestFallbackChain(t *testing.T) {
	base := `
connections:
  - {id: fi, type: link, link: "socks5://203.0.113.1:1080", fallback: nl}
  - {id: nl, type: link, link: "socks5://203.0.113.2:1080", fallback: de}
  - {id: de, type: link, link: "socks5://203.0.113.3:1080"%s}
`
	cfg, err := Parse([]byte(fmt.Sprintf(base, "")))
	require.NoError(t, err)
	assert.Equal(t, "fi,nl,de", strings.Join(cfg.Chain("fi"), ","), "fi chain")
	assert.Equal(t, "de", strings.Join(cfg.Chain("de"), ","), "de chain")
	assert.Equal(t, 60, cfg.Failover.DownAfter, "defaults: %+v", cfg.Failover)
	assert.Equal(t, 120, cfg.Failover.UpAfter, "defaults: %+v", cfg.Failover)
	assert.Equal(t, 15, cfg.Failover.Interval, "defaults: %+v", cfg.Failover)
	cfg, err = Parse([]byte(fmt.Sprintf(base, ", fallback: direct")))
	require.NoError(t, err)
	assert.Equal(t, "fi,nl,de,direct", strings.Join(cfg.Chain("fi"), ","), "with direct")
	for tail, want := range map[string]string{
		", fallback: fi":    "cycle",
		", fallback: de":    "connection itself",
		", fallback: block": "not block",
		", fallback: xx":    "unknown fallback",
	} {
		_, err := Parse([]byte(fmt.Sprintf(base, tail)))
		assert.ErrorContains(t, err, want, "%s", tail)
	}
}

func TestNoTokenFrom(t *testing.T) {
	cfg, err := Parse([]byte("api: {no_token_from: [\"192.168.7.1/24\", \" 10.0.0.0/8 \"]}\n"))
	require.NoError(t, err)
	got := cfg.API.NoTokenPrefixes()
	if assert.Len(t, got, 2) {
		assert.Equal(t, "192.168.7.0/24", got[0].String())
	}
	_, err = Parse([]byte("api: {no_token_from: [\"192.168.7.1\"]}\n"))
	assert.ErrorContains(t, err, "no_token_from", "address without a prefix must fail")
}

func TestFakeIPRequiresSingleIPv4TProxyLAN(t *testing.T) {
	for _, tt := range []struct {
		name, listen string
		mode         InterceptMode
		additional   lanInterfaceNames
		scoped       bool
	}{
		{name: "default", mode: InterceptTProxy},
		{name: "redirect", mode: InterceptRedirect},
		{name: "IPv6 listener", mode: InterceptTProxy, listen: "[::]:5354"},
		{name: "multiple ingress", mode: InterceptTProxy, additional: lanInterfaceNames{"br1"}},
		{name: "scoped ingress", mode: InterceptTProxy, scoped: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{DNS: DNS{Listen: tt.listen}, Intercept: Intercept{Mode: tt.mode}, LAN: LAN{AdditionalInterfaces: tt.additional},
				Groups: []Group{{Name: "Selected", Target: TargetDirect, FakeIP: true, Entries: []string{"example.org"}}}}
			if tt.scoped {
				cfg.OpenWrtScope = &OpenWrtScope{}
			}
			cfg.Defaults()
			err := cfg.Validate()
			if tt.name == "default" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, "fake_ip:")
			}
		})
	}
}

func TestFakeIPGroupSelection(t *testing.T) {
	cfg, err := Parse([]byte(`
intercept: {mode: tproxy}
groups:
  - name: Selected
    target: direct
    fake_ip: true
    entries: [' Example.COM. # comment', "b\u00fccher.example", '192.0.2.0/24', '*.disabled.example']
    disabled_entries: [disabled.example]
  - {name: Duplicate, target: direct, fake_ip: true, entries: [example.com]}
  - {name: Disabled, target: direct, fake_ip: true, disabled: true, entries: ['*.inactive.example']}
  - {name: Ordinary, target: direct, entries: [ordinary.example]}
`))
	require.NoError(t, err)
	require.Equal(t, "example.com,xn--bcher-kva.example", strings.Join(cfg.Clone().FakeIPNames(), ","), "selected names")
	cfg.Groups[0].DisabledEntries = append(cfg.Groups[0].DisabledEntries, "example.com", "xn--bcher-kva.example")
	cfg.Groups[1].Entries = []string{"198.51.100.5"}
	cfg.Intercept.Mode = InterceptRedirect
	require.NoError(t, cfg.Validate(), "groups without active exact domains should not require TPROXY")
	require.Empty(t, cfg.FakeIPNames(), "groups without active exact domains should not require TPROXY")
}

func TestFakeIPGroupValidation(t *testing.T) {
	for _, tt := range []struct {
		name string
		edit func(*Group)
	}{
		{"block", func(g *Group) { g.Target = TargetBlock }},
		{"managed", func(g *Group) { g.Preset = &Preset{ID: "managed"} }},
		{"native", func(g *Group) { g.NativeRuleSets = []string{"srs"} }},
		{"UDP", func(g *Group) { g.Entries, g.UDPPorts = nil, []string{"443"} }},
		{"GeoIP", func(g *Group) { g.Entries, g.Countries = nil, []string{"FI"} }},
		{"wildcard", func(g *Group) { g.Entries = []string{" *.example.org # comment"} }},
		{"leading dot", func(g *Group) { g.Entries = []string{".example.org"} }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := Group{Name: "Test", Target: TargetDirect, FakeIP: true, Entries: []string{"example.org"}}
			tt.edit(&g)
			cfg := Config{Groups: []Group{g}, Intercept: Intercept{Mode: InterceptTProxy}}
			cfg.Defaults()
			require.ErrorContains(t, cfg.Validate(), "fake_ip:", "expected FakeIP validation error")
		})
	}
}

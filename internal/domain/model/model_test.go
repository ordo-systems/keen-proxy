package model

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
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

func TestConfigDefaultsScalarsAndEmptyCollections(t *testing.T) {
	fresh := Config{
		SchemaVersion: 1,
		API:           API{Listen: "0.0.0.0:8086", TokenFile: "/opt/etc/keenproxy/token"},
		LAN:           LAN{Interface: "br0"},
		DNS:           DNS{Listen: "0.0.0.0:5354", Fallback: "127.0.0.1:53"},
		Failover:      Failover{URL: "http://cp.cloudflare.com/generate_204", Interval: 15, DownAfter: 60, UpAfter: 120},
		Intercept:     Intercept{Mode: "redirect", TCPPort: 7901, UDPPort: 7902, FWMark: 0x2000, RouteTable: 120},
		GeoIP: GeoIP{Databases: []GeoIPDatabase{
			{ID: "dbip", Enabled: true}, {ID: "ip-location-db"}, {ID: "loyalsoldier"}, {ID: "ip2location-lite"},
			{ID: "runetfreedom-ru"}, {ID: "runetfreedom-services"},
		}},
	}
	configured := Config{
		SchemaVersion: -2,
		API:           API{Listen: "192.0.2.1:1234", TokenFile: "/synthetic/panel-token", NoTokenFrom: []string{}},
		LAN:           LAN{Interface: " demo0 ", AdditionalInterfaces: lanInterfaceNames{}},
		DNS:           DNS{Listen: "192.0.2.2:2345", Fallback: "192.0.2.3:3456", Upstreams: []string{}, Bootstrap: map[string]string{}},
		Failover:      Failover{URL: "https://probe.example/check", Interval: -17, DownAfter: 47, UpAfter: 109},
		Intercept:     Intercept{Mode: "tproxy", TCPPort: 4101, UDPPort: 5202, FWMark: 0x4242, RouteTable: 307},
		GeoIP:         GeoIP{Databases: []GeoIPDatabase{}},
		Connections:   []Connection{},
		Subscriptions: []Subscription{},
		Groups:        []Group{},
		Networks:      []Network{},
		Clients:       []Client{},
	}
	configuredWant := configured
	configuredWant.GeoIP = fresh.GeoIP
	configuredWant.DNS.Bootstrap = map[string]string{}
	partial := Config{API: API{TokenFile: "/synthetic/token-only"}, Intercept: Intercept{UDPPort: 5202}, Failover: Failover{DownAfter: 47}}
	partialWant := fresh
	partialWant.API.TokenFile = "/synthetic/token-only"
	partialWant.Intercept.UDPPort = 5202
	partialWant.Failover.DownAfter = 47
	for _, tc := range []struct {
		name string
		in   Config
		want Config
	}{
		{"zero retains nil collections", Config{}, fresh},
		{"set values and empty collections", configured, configuredWant},
		{"independent sibling defaults", partial, partialWant},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.in
			for pass := 1; pass <= 2; pass++ {
				cfg.Defaults()
				assert.Equal(t, tc.want, cfg, "pass %d", pass)
			}
		})
	}
}

func TestConfigDefaultsLegacyNormalizationAndOwnership(t *testing.T) {
	const oldLink = " \ttt://legacy.example \n"
	legacy := &TrustTunnel{Link: oldLink, Binary: "/synthetic/legacy-client", SocksPort: 3128}
	conflict := TrustTunnel{Link: "tt://other.example"}
	countries := []string{" jp ", "\tde\n", "jp", "\t"}
	groups := []Group{
		{Name: "later-name", Countries: countries, Categories: []string{" \u00a0\u0142ab \t", "a"}, DisabledCountries: []string{" jP "}, DisabledCategories: []string{" z ", "a"}, Entries: []string{" Keep.Example "}},
		{Name: "earlier-name", Countries: []string{}, DisabledCategories: []string{}},
	}
	subscriptions := []Subscription{
		{ID: "second-id", AutoUpdate: true},
		{ID: "first-id", Mode: "manual", AutoUpdate: true, RefreshInterval: 750},
		{ID: "local", Disabled: true},
	}
	connections := []Connection{
		{ID: "migrate", Type: "trusttunnel", TrustTunnel: legacy, Disabled: true, Fallback: "direct"},
		{ID: "conflict", Type: "link", Link: " tt://keep.example ", TrustTunnel: &conflict},
		{ID: "redundant", Type: "link", Link: oldLink, TrustTunnel: legacy},
	}
	cfg := Config{
		Groups: groups, Subscriptions: subscriptions, Connections: connections,
		GeoIP: GeoIP{DownloadVia: "direct", File: "/synthetic/legacy.mmdb", URL: "https://ignored.example/db"},
	}
	wantGroups := []Group{
		{Name: "later-name", Countries: []string{"JP", "DE", "JP", ""}, Categories: []string{"\u0141AB", "A"}, DisabledCountries: []string{"JP"}, DisabledCategories: []string{"Z", "A"}, Entries: []string{" Keep.Example "}},
		{Name: "earlier-name", Countries: []string{}, DisabledCategories: []string{}},
	}
	wantSubscriptions := []Subscription{
		{ID: "second-id", Mode: "auto", AutoUpdate: true, RefreshInterval: 600},
		{ID: "first-id", Mode: "manual", AutoUpdate: true, RefreshInterval: 750},
		{ID: "local", Mode: "auto", Disabled: true},
	}
	wantConnections := []Connection{
		{ID: "migrate", Type: "link", Link: "tt://legacy.example", Disabled: true, Fallback: "direct"},
		{ID: "conflict", Type: "link", Link: " tt://keep.example ", TrustTunnel: &TrustTunnel{Link: "tt://other.example"}},
		{ID: "redundant", Type: "link", Link: oldLink},
	}
	wantGeo := GeoIP{DownloadVia: "direct", Databases: []GeoIPDatabase{
		{ID: "custom", Name: "Custom", File: "/synthetic/legacy.mmdb", Enabled: true},
		{ID: "dbip"}, {ID: "ip-location-db"}, {ID: "loyalsoldier"}, {ID: "ip2location-lite"}, {ID: "runetfreedom-ru"}, {ID: "runetfreedom-services"},
	}}
	for pass := 1; pass <= 2; pass++ {
		cfg.Defaults()
		for _, check := range []struct {
			name      string
			got, want any
		}{
			{"groups", cfg.Groups, wantGroups},
			{"subscriptions", cfg.Subscriptions, wantSubscriptions},
			{"connections", cfg.Connections, wantConnections},
			{"geoip", cfg.GeoIP, wantGeo},
			{"caller-owned groups", groups, wantGroups},
			{"caller-owned labels", countries, []string{"JP", "DE", "JP", ""}},
			{"caller-owned subscriptions", subscriptions, wantSubscriptions},
			{"caller-owned connections", connections, wantConnections},
			{"detached legacy payload", *legacy, TrustTunnel{Link: oldLink, Binary: "/synthetic/legacy-client", SocksPort: 3128}},
		} {
			assert.Equal(t, check.want, check.got, "pass %d: %s", pass, check.name)
		}
	}
}

func TestConfigDefaultsDatabasePriorityAndIndependence(t *testing.T) {
	const legacyURL = "https://legacy.example/db"
	existing := []GeoIPDatabase{{ID: "loyalsoldier", Enabled: true}, {ID: "dbip"}}
	cfg := Config{GeoIP: GeoIP{Databases: existing, URL: legacyURL}}
	want := GeoIP{URL: legacyURL, Databases: []GeoIPDatabase{
		{ID: "loyalsoldier", Enabled: true}, {ID: "dbip"}, {ID: "ip-location-db"}, {ID: "ip2location-lite"}, {ID: "runetfreedom-ru"}, {ID: "runetfreedom-services"},
	}}
	for pass := 1; pass <= 2; pass++ {
		cfg.Defaults()
		assert.Equal(t, want, cfg.GeoIP, "pass %d: geoip", pass)
	}

	var first, second Config
	first.Defaults()
	second.Defaults()
	require.NotEmpty(t, first.GeoIP.Databases, "fresh database list is missing")
	require.NotEmpty(t, second.GeoIP.Databases, "fresh database list is missing")
	first.GeoIP.Databases[0].Enabled = false
	first.Defaults()
	assert.Equal(t, GeoIPDatabase{ID: "dbip"}, first.GeoIP.Databases[0], "edited dbip")
	assert.Equal(t, GeoIPDatabase{ID: "dbip", Enabled: true}, second.GeoIP.Databases[0], "independent dbip")
}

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

func TestFakeIPNamesRegression(t *testing.T) {
	oversizedName := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("b", 63)
	oversizedLabel := strings.Repeat("a", 64) + ".example"
	cfg := Config{Groups: []Group{
		{Name: "Manual", FakeIP: true, Target: TargetDirect,
			Entries: []string{
				" Zeta.EXAMPLE. # * comment", "Beta.example", "b\u00fccher.example", "beta.example",
				" Disabled.EXAMPLE. ", "*.disabled-wildcard.example", "shared.example",
				"192.0.2.1", "198.51.100.0/24", "# empty",
				" *.wild.example # comment", ".suffix.example", oversizedName, oversizedLabel,
			},
			DisabledEntries: []string{"disabled.example", "disabled-wildcard.example", "shared.example"}},
		{Name: "Other", FakeIP: true, Target: "tunnel", Entries: []string{"alpha.example", "ZETA.example", "shared.example"}},
		{Name: "Disabled", FakeIP: true, Disabled: true, Target: TargetBlock, Entries: []string{"disabled-group.example"}},
		{Name: "No opt-in", Entries: []string{"not-opted-in.example"}},
		{Name: "Blocked", FakeIP: true, Target: TargetBlock, Entries: []string{"blocked.example", "*.blocked.example"}},
		{Name: "Preset", FakeIP: true, Preset: &Preset{ID: "test"}, Entries: []string{"preset.example"}},
		{Name: "Rule set", FakeIP: true, NativeRuleSets: []string{"synthetic"}, Entries: []string{"native.example"}},
		{Name: "UDP", FakeIP: true, UDPPorts: []string{"443"}, Entries: []string{"udp.example"}},
		{Name: "Countries", FakeIP: true, Countries: []string{"FI"}, Entries: []string{"country.example"}},
		{Name: "Categories", FakeIP: true, Categories: []string{"test"}, Entries: []string{"category.example"}},
	}}

	before, err := cfg.Marshal()
	require.NoError(t, err)
	want := []string{"alpha.example", "beta.example", "shared.example", "xn--bcher-kva.example", "zeta.example"}
	if got := cfg.FakeIPNames(); assert.Equal(t, want, got, "FakeIPNames") {
		got[0] = "changed.example"
	}

	var diagnostics []string
	got := cfg.fakeIPNames(func(format string, args ...any) {
		diagnostics = append(diagnostics, fmt.Sprintf(format, args...))
	})
	assert.Equal(t, want, got, "FakeIP names with diagnostics")
	wantDiagnostics := []string{
		`groups[0] "Manual" fake_ip: " *.wild.example # comment" must be a plain domain name (no wildcard or leading dot)`,
		`groups[0] "Manual" fake_ip: ".suffix.example" must be a plain domain name (no wildcard or leading dot)`,
		fmt.Sprintf(`groups[0] "Manual" fake_ip: %q must be a plain domain name (no wildcard or leading dot)`, oversizedName),
		fmt.Sprintf(`groups[0] "Manual" fake_ip: %q must be a plain domain name (no wildcard or leading dot)`, oversizedLabel),
		`groups[4] "Blocked" fake_ip: only ordinary manual groups support FakeIP`,
		`groups[5] "Preset" fake_ip: only ordinary manual groups support FakeIP`,
		`groups[6] "Rule set" fake_ip: only ordinary manual groups support FakeIP`,
		`groups[7] "UDP" fake_ip: only ordinary manual groups support FakeIP`,
		`groups[8] "Countries" fake_ip: only ordinary manual groups support FakeIP`,
		`groups[9] "Categories" fake_ip: only ordinary manual groups support FakeIP`,
	}
	assert.Equal(t, wantDiagnostics, diagnostics, "FakeIP diagnostics")

	after, err := cfg.Marshal()
	require.NoError(t, err)
	assert.Equal(t, before, after, "collecting or changing the returned names modified the configuration")
	assert.Nil(t, (&Config{}).FakeIPNames(), "empty configuration")
}

func syntheticBypassRule() InterceptionBypass {
	return InterceptionBypass{
		Name: "test", Enabled: true, Protocols: []string{"tcp"},
		Sources: []string{"192.0.2.3"}, Destinations: []string{"203.0.113.0/24"},
	}
}

func TestBypassMatchesPreservesExpansionOrder(t *testing.T) {
	scoped := InterceptionBypass{
		Name: "guest", Enabled: true, Interface: "guest", Protocols: []string{"udp", "tcp"},
		Sources: []string{"192.0.2.10", "192.0.2.32/27"}, Destinations: []string{"198.51.100.1", "198.51.100.0/25"},
	}
	skipped := syntheticBypassRule()
	skipped.Enabled = false
	skipped.Destinations = []string{"198.18.0.1"}
	c := &Config{
		LAN:                LAN{Interface: "home", AdditionalInterfaces: []string{"guest"}},
		InterceptionBypass: []InterceptionBypass{scoped, skipped, syntheticBypassRule()},
	}
	want := []BypassMatch{
		{"guest", "udp", netip.MustParsePrefix("192.0.2.10/32"), netip.MustParsePrefix("198.51.100.1/32")},
		{"guest", "udp", netip.MustParsePrefix("192.0.2.10/32"), netip.MustParsePrefix("198.51.100.0/25")},
		{"guest", "udp", netip.MustParsePrefix("192.0.2.32/27"), netip.MustParsePrefix("198.51.100.1/32")},
		{"guest", "udp", netip.MustParsePrefix("192.0.2.32/27"), netip.MustParsePrefix("198.51.100.0/25")},
		{"guest", "tcp", netip.MustParsePrefix("192.0.2.10/32"), netip.MustParsePrefix("198.51.100.1/32")},
		{"guest", "tcp", netip.MustParsePrefix("192.0.2.10/32"), netip.MustParsePrefix("198.51.100.0/25")},
		{"guest", "tcp", netip.MustParsePrefix("192.0.2.32/27"), netip.MustParsePrefix("198.51.100.1/32")},
		{"guest", "tcp", netip.MustParsePrefix("192.0.2.32/27"), netip.MustParsePrefix("198.51.100.0/25")},
		{"", "tcp", netip.MustParsePrefix("192.0.2.3/32"), netip.MustParsePrefix("203.0.113.0/24")},
	}
	got, err := c.BypassMatches(true)
	require.NoError(t, err)
	require.Equal(t, want, got)

	c.InterceptionBypass[1].Enabled = true
	got, err = c.BypassMatches(false)
	require.NoError(t, err, "inactive FakeIP must leave its range available")
	require.Len(t, got, 10, "inactive FakeIP must leave its range available")
	require.Equal(t, BypassMatch{"", "tcp", netip.MustParsePrefix("192.0.2.3/32"), netip.MustParsePrefix("198.18.0.1/32")}, got[8], "inactive FakeIP must leave its range available")
}

func TestBypassMatchesNilWhenNoRuleEmitsMatches(t *testing.T) {
	disabled := syntheticBypassRule()
	disabled.Enabled = false
	for _, rules := range [][]InterceptionBypass{nil, {}, {disabled}} {
		c := &Config{InterceptionBypass: rules}
		got, err := c.BypassMatches(false)
		assert.NoError(t, err, "rules=%#v", rules)
		assert.Nil(t, got, "rules=%#v", rules)
	}
}

func TestBypassMatchesFirstDiagnostic(t *testing.T) {
	const invalidProtocols = "[1].protocols must contain tcp, udp or both without duplicates"
	for _, tt := range []struct {
		name   string
		change func(*InterceptionBypass)
		want   string
		fakeIP bool
	}{
		{"name before interface", func(r *InterceptionBypass) { r.Name, r.Interface = " \t", "outside" }, "[1].name is required", false},
		{"unconfigured interface before protocols", func(r *InterceptionBypass) { r.Interface, r.Protocols = "outside", nil }, "[1].interface must be a configured LAN interface", false},
		{"configured unsafe interface", func(r *InterceptionBypass) { r.Interface = "unsafe+" }, "[1].interface must be a configured LAN interface", false},
		{"missing protocols", func(r *InterceptionBypass) { r.Protocols = nil }, invalidProtocols, false},
		{"too many protocols", func(r *InterceptionBypass) { r.Protocols = []string{"udp", "tcp", "icmp"} }, invalidProtocols, false},
		{"duplicate protocols before unknown values", func(r *InterceptionBypass) { r.Protocols = []string{"icmp", "icmp"} }, invalidProtocols, false},
		{"invalid protocol before missing sources", func(r *InterceptionBypass) { r.Protocols, r.Sources = []string{"udp", "icmp"}, nil }, "[1].protocols: expected tcp or udp", false},
		{"missing sources", func(r *InterceptionBypass) { r.Sources = nil }, "[1] requires sources and destinations", false},
		{"missing destinations", func(r *InterceptionBypass) { r.Destinations = nil }, "[1] requires sources and destinations", false},
		{"disabled source before destination", func(r *InterceptionBypass) {
			r.Enabled, r.Sources, r.Destinations = false, []string{"192.0.2.1/24"}, []string{"::1"}
		}, `[1].sources: expected IPv4 address or network with prefix length 1–32, got "192.0.2.1/24"`, false},
		{"disabled malformed destination", func(r *InterceptionBypass) {
			r.Enabled, r.Destinations = false, []string{"::1"}
		}, `[1].destinations: expected IPv4 address or network with prefix length 1–32, got "::1"`, false},
		{"destination syntax before FakeIP conflict", func(r *InterceptionBypass) {
			r.Destinations = []string{"198.18.0.1", "::1"}
		}, `[1].destinations: expected IPv4 address or network with prefix length 1–32, got "::1"`, false},
		{"first FakeIP conflict", func(r *InterceptionBypass) {
			r.Destinations = []string{"203.0.113.0/24", "198.19.0.0/16", "198.18.0.1"}
		}, "[1].destinations: reserved FakeIP range overlaps a protected destination (198.19.0.0/16)", true},
		{"FakeIP conflict at first destination", func(r *InterceptionBypass) {
			r.Destinations = []string{"198.16.0.0/12", "203.0.113.0/24"}
		}, "[1].destinations: reserved FakeIP range overlaps a protected destination (198.16.0.0/12)", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rule := syntheticBypassRule()
			tt.change(&rule)
			c := &Config{
				LAN:                LAN{Interface: "home", AdditionalInterfaces: []string{"unsafe+"}},
				InterceptionBypass: []InterceptionBypass{syntheticBypassRule(), rule},
			}
			got, err := c.BypassMatches(true)
			require.Nil(t, got)
			require.EqualError(t, err, tt.want)
			if tt.fakeIP {
				require.ErrorIs(t, err, ErrFakeIPPoolConflict)
			} else {
				require.NotErrorIs(t, err, ErrFakeIPPoolConflict)
			}
		})
	}
}

func TestBypassMatchesBudgetIncludesDisabledRules(t *testing.T) {
	disabled := syntheticBypassRule()
	disabled.Enabled = false
	disabled.Protocols = []string{"tcp", "udp"}
	disabled.Sources = slices.Repeat([]string{"192.0.2.3"}, 255)
	disabled.Destinations = []string{"203.0.113.1", "203.0.113.2"}
	active := syntheticBypassRule()
	active.Protocols = []string{"tcp", "udp"}
	active.Destinations = []string{"203.0.113.3", "203.0.113.4"}
	c := &Config{InterceptionBypass: []InterceptionBypass{disabled, active}}
	got, err := c.BypassMatches(false)
	require.NoError(t, err, "exactly 1024 combinations")
	require.Len(t, got, 4, "exactly 1024 combinations")

	invalid := syntheticBypassRule()
	invalid.Sources = []string{"not-an-address"}
	c.InterceptionBypass = append(c.InterceptionBypass, invalid)
	got, err = c.BypassMatches(false)
	const want = "[2] exceeds the limit of 1024 source/destination/protocol combinations"
	require.Nil(t, got, "1025 combinations")
	require.EqualError(t, err, want, "1025 combinations")
}

func TestLiteralInterfaceValidationLimits(t *testing.T) {
	const ingress = "\n  lan.interface: expected one interface name (use lan.additional_interfaces for more)"
	const exclusion = "\n  lan.additional_wans[0]: expected one non-loopback interface name"
	for _, tt := range []struct {
		name, literal, want string
		wan                 bool
	}{
		{name: "ingress_at_limit", literal: strings.Repeat("x", 15)},
		{name: "ingress_over_limit", literal: strings.Repeat("x", 16), want: ingress},
		{name: "wan_at_limit", literal: strings.Repeat("w", 127), wan: true},
		{name: "wan_over_limit", literal: strings.Repeat("w", 128), wan: true, want: exclusion},
		{name: "empty", want: ingress},
		{name: "dot", literal: ".", want: ingress},
		{name: "parent", literal: "..", want: ingress},
		{name: "leading_dash", literal: "-lan", want: ingress},
		{name: "trailing_plus", literal: "lan+", want: ingress},
		{name: "interior_punctuation", literal: "LAN-guest+2"},
		{name: "whitespace", literal: "lan guest", want: ingress},
		{name: "non_ascii", literal: "lan\u00e9", want: ingress},
		{name: "separator", literal: "lan/guest", want: ingress},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{}
			cfg.Defaults()
			if tt.wan {
				cfg.LAN.AdditionalWANs = []string{tt.literal}
			} else {
				cfg.LAN.Interface = tt.literal
			}
			assertGroupLANValidation(t, cfg.Validate(), tt.want)
			if tt.wan {
				assert.Equal(t, wanInterfaceNames{tt.literal}, cfg.LAN.AdditionalWANs, "additional WAN names changed")
			} else {
				assert.Equal(t, tt.literal, cfg.LAN.Interface, "ingress name changed")
			}
		})
	}
}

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

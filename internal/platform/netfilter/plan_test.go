package netfilter

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testPlan(mode model.InterceptMode) Plan {
	return Plan{
		Mode: mode, Interfaces: []string{"br0"}, DNSPort: 5354, TCPPort: 7901, UDPPort: 7902, FWMark: 0x2000,
		Sources:  []netip.Prefix{netip.MustParsePrefix("192.168.7.104/32")},
		Excluded: []netip.Addr{netip.MustParseAddr("192.168.7.88")},
		Bypass:   []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")},
	}
}

func TestRenderTProxy(t *testing.T) {
	want := `*nat
:KEENPROXY_DNS - [0:0]
:KEENPROXY_TCP - [0:0]
-A KEENPROXY_DNS -i br0 -p udp -m udp --dport 53 -j REDIRECT --to-ports 5354
-A KEENPROXY_DNS -i br0 -p tcp -m tcp --dport 53 -j REDIRECT --to-ports 5354
-A KEENPROXY_TCP -d 192.168.0.0/16 -j RETURN
-A KEENPROXY_TCP -s 192.168.7.88/32 -j RETURN
-A KEENPROXY_TCP -p tcp -m tcp --dport 53 -j RETURN
-A KEENPROXY_TCP -i br0 -s 192.168.7.104/32 -p tcp -j REDIRECT --to-ports 7901-7932
COMMIT
*mangle
:KEENPROXY_UDP - [0:0]
-A KEENPROXY_UDP -d 192.168.0.0/16 -j RETURN
-A KEENPROXY_UDP -p udp -m udp --dport 53 -j RETURN
-A KEENPROXY_UDP -p udp -m udp --dport 443 -j RETURN
-A KEENPROXY_UDP -s 192.168.7.88/32 -j RETURN
-A KEENPROXY_UDP -p udp -m conntrack --ctstate DNAT --ctdir REPLY -j RETURN
-A KEENPROXY_UDP -i br0 -s 192.168.7.104/32 -p udp -j TPROXY --on-port 7902 --on-ip 127.0.0.1 --tproxy-mark 0x2000/0x2000
COMMIT
*filter
:KEENPROXY_QUIC - [0:0]
:KEENPROXY_DNS_GUARD - [0:0]
-A KEENPROXY_QUIC -s 192.168.7.88/32 -j RETURN
-A KEENPROXY_QUIC -p udp --dport 443 -m conntrack --ctstate DNAT -j RETURN
-A KEENPROXY_QUIC -i br0 -s 192.168.7.104/32 -p udp -m udp --dport 443 -j REJECT --reject-with icmp-port-unreachable
COMMIT
`
	assert.Equal(t, want, testPlan(model.InterceptTProxy).Render())
}

func TestRenderProtectedPrefixesReturnBeforeInterception(t *testing.T) {
	for _, mode := range []model.InterceptMode{model.InterceptRedirect, model.InterceptTProxy} {
		t.Run(string(mode), func(t *testing.T) {
			p := testPlan(mode)
			p.ProtectedPrefixes = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
			rules := p.Render()
			checks := [][2]string{{ChainTCP, "-p tcp -j REDIRECT"}, {ChainQUIC, "-p udp -m udp --dport 443 -j REJECT"}}
			if mode == model.InterceptTProxy {
				checks = append(checks, [2]string{ChainUDP, "-p udp -j TPROXY"})
			}
			for _, check := range checks {
				ret := strings.Index(rules, "-A "+check[0]+" -d 192.0.2.0/24 -j RETURN\n")
				action := strings.Index(rules, "-A "+check[0]+" -i br0 -s 192.168.7.104/32 "+check[1])
				assert.GreaterOrEqual(t, ret, 0, "%s must return protected destinations before interception:\n%s", check[0], rules)
				assert.Greater(t, action, ret, "%s must return protected destinations before interception:\n%s", check[0], rules)
			}
		})
	}
}

func TestRenderDNSBypassIsScopedToLANPort53(t *testing.T) {
	for _, mode := range []model.InterceptMode{model.InterceptRedirect, model.InterceptTProxy} {
		t.Run(string(mode), func(t *testing.T) {
			p := testPlan(mode)
			p.BlockEncryptedDNS = true
			baseline := p.Render()
			p.DNSBypassSources = []netip.Addr{netip.MustParseAddr("192.168.7.104")}
			dnsReturns := "-A KEENPROXY_DNS -i br0 -s 192.168.7.104/32 -p udp -m udp --dport 53 -j RETURN\n" +
				"-A KEENPROXY_DNS -i br0 -s 192.168.7.104/32 -p tcp -m tcp --dport 53 -j RETURN\n"
			firstDNSRule := "-A KEENPROXY_DNS "
			want := strings.Replace(baseline, firstDNSRule, dnsReturns+firstDNSRule, 1)
			assert.Equal(t, want, p.Render())
		})
	}
}

func TestRenderMultipleIngressInterfaces(t *testing.T) {
	for _, mode := range []model.InterceptMode{model.InterceptRedirect, model.InterceptTProxy} {
		t.Run(string(mode), func(t *testing.T) {
			p := testPlan(mode)
			p.BlockEncryptedDNS = true
			p.DNSBypassSources = []netip.Addr{netip.MustParseAddr("192.168.7.104")}
			single := p.Render()
			p.Interfaces = append(p.Interfaces, "wg-home")

			// Repeat only interface-scoped rule blocks, keeping every shared
			// chain, bypass, exclusion, and port return exactly where it was.
			var want, secondary strings.Builder
			for line := range strings.SplitAfterSeq(single, "\n") {
				if strings.Contains(line, " -i br0 ") {
					want.WriteString(line)
					secondary.WriteString(strings.Replace(line, " -i br0 ", " -i wg-home ", 1))
					continue
				}
				want.WriteString(secondary.String())
				secondary.Reset()
				want.WriteString(line)
			}
			assert.Equal(t, want.String(), p.Render())
		})
	}
}

func TestRenderRedirectHasNoMangle(t *testing.T) {
	p := testPlan(model.InterceptRedirect)
	got := p.Render()
	for _, bad := range []string{"*mangle", "TPROXY"} {
		assert.NotContains(t, got, bad, "redirect mode must not contain %q", bad)
	}
	for _, j := range p.Jumps() {
		assert.NotEqual(t, "mangle", j.Table, "unexpected jump %+v", j)
	}
}

func TestRenderTCPRedirectRangeAtUpperPortLimit(t *testing.T) {
	for _, tc := range []struct {
		base uint16
		want string
	}{
		{65530, "65530-65535"},
		{65535, "65535"},
	} {
		p := testPlan(model.InterceptRedirect)
		p.TCPPort = tc.base
		want := "-A KEENPROXY_TCP -i br0 -s 192.168.7.104/32 -p tcp -j REDIRECT --to-ports " + tc.want + "\n"
		assert.Contains(t, p.Render(), want, "TCP base %d", tc.base)
	}
}

func TestRenderNoSourcesKeepsDNSOnly(t *testing.T) {
	p := testPlan(model.InterceptTProxy)
	p.Sources = nil
	got := p.Render()
	assert.NotContains(t, got, "REDIRECT --to-ports 7901", "traffic must not be intercepted without participants")
	assert.NotContains(t, got, "TPROXY", "traffic must not be intercepted without participants")
	assert.NotContains(t, got, "REJECT", "traffic must not be intercepted without participants")
	assert.Contains(t, got, "--dport 53 -j REDIRECT --to-ports 5354", "DNS must always be intercepted")
}

func TestInterfaceRuleCountMatchesRender(t *testing.T) {
	mixed := func(mode model.InterceptMode) Plan {
		p := testPlan(mode)
		p.Interfaces = []string{"br0", "wg-home"}
		p.DNSBypassSources = []netip.Addr{netip.MustParseAddr("192.168.7.104"), netip.MustParseAddr("192.168.7.105")}
		p.BlockEncryptedDNS = true
		p.Sources = []netip.Prefix{netip.MustParsePrefix("192.168.7.0/24"), netip.MustParsePrefix("198.51.100.0/24")}
		p.SourcesIngress = []IngressSource{{IP: netip.MustParseAddr("192.168.7.104"), Interface: "br0"}}
		p.ExcludedIngress = []IngressSource{{IP: netip.MustParseAddr("192.168.7.88"), Interface: "br0"}}
		return p
	}
	for _, tc := range []struct {
		name  string
		mode  model.InterceptMode
		build func(model.InterceptMode) Plan
		want  int
	}{
		{"mixed tproxy", model.InterceptTProxy, mixed, 38},
		{"mixed redirect", model.InterceptRedirect, mixed, 32},
		{"exclusions without sources", model.InterceptTProxy, func(mode model.InterceptMode) Plan {
			p := mixed(mode)
			p.Sources, p.SourcesIngress = nil, nil
			return p
		}, 21},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.build(tc.mode)
			assert.Equal(t, tc.want, p.InterfaceRuleCount(), "InterfaceRuleCount()")
			assert.Equal(t, tc.want, strings.Count(p.Render(), "-i "), "Render interface-scoped rules")
		})
	}
}

func TestPlanRenderRulePrecedence(t *testing.T) {
	addr, prefix := netip.MustParseAddr, netip.MustParsePrefix
	p := Plan{
		Mode: model.InterceptTProxy, Interfaces: []string{"lan-b", "lan-a"},
		DNSPort: 853, TCPPort: 65535, UDPPort: 7902, FWMark: 0x2a00,
		FakeIP: true, BlockEncryptedDNS: true,
		DNSBypassSources: []netip.Addr{addr("192.0.2.9")},
		Sources:          []netip.Prefix{prefix("192.0.2.0/24"), prefix("203.0.113.0/24")},
		SourcesIngress:   []IngressSource{{IP: addr("198.51.100.8"), Interface: "lan-a"}},
		Excluded:         []netip.Addr{addr("192.0.2.7")},
		ExcludedIngress:  []IngressSource{{IP: addr("192.0.2.6"), Interface: "lan-b"}},
		Bypass:           []netip.Prefix{prefix("10.0.0.0/8"), prefix("203.0.113.0/25")},
		// Covered and equal prefixes do not repeat in TCP/UDP; a broader
		// prefix with an overlapping address must still be written.
		ProtectedPrefixes: []netip.Prefix{prefix("10.1.0.0/16"), prefix("10.0.0.0/8"), prefix("203.0.113.0/24")},
		InterceptionBypass: []model.BypassMatch{
			{Interface: "lan-a", Protocol: "udp", Source: prefix("192.0.2.0/24"), Destination: prefix("198.51.100.0/24")},
			{Protocol: "tcp", Source: prefix("192.0.2.0/24"), Destination: prefix("198.51.100.0/24")},
		},
		OpenWrtScope: &OpenWrtScopePlan{
			Ingress: "lan-b", DNSListen: netip.MustParseAddrPort("192.0.2.1:15354"),
			ExcludedSources: []netip.Prefix{prefix("192.0.2.4/32")},
			Destinations:    []netip.Prefix{prefix("10.2.0.0/16")},
		},
	}
	const want = `*nat
:KEENPROXY_DNS - [0:0]
:KEENPROXY_TCP - [0:0]
-A KEENPROXY_DNS -i lan-a -s 192.0.2.9/32 -p udp -m udp --dport 53 -j RETURN
-A KEENPROXY_DNS -i lan-a -s 192.0.2.9/32 -p tcp -m tcp --dport 53 -j RETURN
-A KEENPROXY_DNS -i lan-a -p udp -m udp --dport 53 -j REDIRECT --to-ports 853
-A KEENPROXY_DNS -i lan-a -p tcp -m tcp --dport 53 -j REDIRECT --to-ports 853
-A KEENPROXY_TCP -d 10.0.0.0/8 -j RETURN
-A KEENPROXY_TCP -d 203.0.113.0/25 -j RETURN
-A KEENPROXY_TCP -d 203.0.113.0/24 -j RETURN
-A KEENPROXY_TCP -s 192.0.2.7/32 -j RETURN
-A KEENPROXY_TCP -i lan-b -s 192.0.2.6/32 -j RETURN
-A KEENPROXY_TCP -p tcp -m tcp --dport 53 -j RETURN
-A KEENPROXY_TCP -s 192.0.2.0/24 -d 198.51.100.0/24 -j RETURN
-A KEENPROXY_TCP -i lan-a -s 198.51.100.8/32 -p tcp -j REDIRECT --to-ports 65535
-A KEENPROXY_TCP -i lan-b -s 192.0.2.0/24 -p tcp -j REDIRECT --to-ports 65535
-A KEENPROXY_TCP -i lan-b -s 203.0.113.0/24 -p tcp -j REDIRECT --to-ports 65535
-A KEENPROXY_TCP -i lan-a -s 192.0.2.0/24 -p tcp -j REDIRECT --to-ports 65535
-A KEENPROXY_TCP -i lan-a -s 203.0.113.0/24 -p tcp -j REDIRECT --to-ports 65535
COMMIT
*mangle
:KEENPROXY_UDP - [0:0]
-A KEENPROXY_UDP -d 10.0.0.0/8 -j RETURN
-A KEENPROXY_UDP -d 203.0.113.0/25 -j RETURN
-A KEENPROXY_UDP -d 203.0.113.0/24 -j RETURN
-A KEENPROXY_UDP -p udp -m udp --dport 53 -j RETURN
-A KEENPROXY_UDP -p udp -m udp --dport 443 -j RETURN
-A KEENPROXY_UDP -s 192.0.2.7/32 -j RETURN
-A KEENPROXY_UDP -i lan-b -s 192.0.2.6/32 -j RETURN
-A KEENPROXY_UDP -p udp -m conntrack --ctstate DNAT --ctdir REPLY -j RETURN
-A KEENPROXY_UDP -i lan-a -s 192.0.2.0/24 -d 198.51.100.0/24 -j RETURN
-A KEENPROXY_UDP -i lan-a -s 198.51.100.8/32 -p udp -j TPROXY --on-port 7902 --on-ip 127.0.0.1 --tproxy-mark 0x2a00/0x2a00
-A KEENPROXY_UDP -i lan-b -s 192.0.2.0/24 -p udp -j TPROXY --on-port 7902 --on-ip 127.0.0.1 --tproxy-mark 0x2a00/0x2a00
-A KEENPROXY_UDP -i lan-b -s 203.0.113.0/24 -p udp -j TPROXY --on-port 7902 --on-ip 127.0.0.1 --tproxy-mark 0x2a00/0x2a00
-A KEENPROXY_UDP -i lan-a -s 192.0.2.0/24 -p udp -j TPROXY --on-port 7902 --on-ip 127.0.0.1 --tproxy-mark 0x2a00/0x2a00
-A KEENPROXY_UDP -i lan-a -s 203.0.113.0/24 -p udp -j TPROXY --on-port 7902 --on-ip 127.0.0.1 --tproxy-mark 0x2a00/0x2a00
COMMIT
*filter
:KEENPROXY_QUIC - [0:0]
:KEENPROXY_DNS_GUARD - [0:0]
-A KEENPROXY_QUIC -d 198.18.0.0/15 -j REJECT
-A KEENPROXY_DNS_GUARD -i lan-b -p udp -d 192.0.2.1 --dport 15354 -m conntrack --ctdir ORIGINAL --ctorigdstport 53 --ctstate DNAT -j RETURN
-A KEENPROXY_DNS_GUARD -p udp -d 192.0.2.1 --dport 15354 -j REJECT
-A KEENPROXY_DNS_GUARD -i lan-b -p tcp -d 192.0.2.1 --dport 15354 -m conntrack --ctdir ORIGINAL --ctorigdstport 53 --ctstate DNAT -j RETURN
-A KEENPROXY_DNS_GUARD -p tcp -d 192.0.2.1 --dport 15354 -j REJECT
-A KEENPROXY_DNS_GUARD -i lan-b -p tcp --dport 853 -j REJECT
-A KEENPROXY_DNS_GUARD -i lan-b -p tcp -m conntrack --ctdir ORIGINAL --ctorigdstport 853 -j REJECT
-A KEENPROXY_DNS_GUARD -i lan-b -p udp --dport 853 -j REJECT
-A KEENPROXY_DNS_GUARD -i lan-b -p udp -m conntrack --ctdir ORIGINAL --ctorigdstport 853 -j REJECT
-A KEENPROXY_DNS_GUARD -i lan-a -p tcp --dport 853 -m conntrack --ctdir ORIGINAL --ctorigdstport 53 --ctstate DNAT -j RETURN
-A KEENPROXY_QUIC -i lan-a -p tcp --dport 853 -m conntrack --ctdir ORIGINAL --ctorigdstport 53 --ctstate DNAT -j REJECT
-A KEENPROXY_DNS_GUARD -i lan-a -p tcp --dport 853 -j REJECT
-A KEENPROXY_DNS_GUARD -i lan-a -p tcp -m conntrack --ctdir ORIGINAL --ctorigdstport 853 -j REJECT
-A KEENPROXY_DNS_GUARD -i lan-a -p udp --dport 853 -m conntrack --ctdir ORIGINAL --ctorigdstport 53 --ctstate DNAT -j RETURN
-A KEENPROXY_QUIC -i lan-a -p udp --dport 853 -m conntrack --ctdir ORIGINAL --ctorigdstport 53 --ctstate DNAT -j REJECT
-A KEENPROXY_DNS_GUARD -i lan-a -p udp --dport 853 -j REJECT
-A KEENPROXY_DNS_GUARD -i lan-a -p udp -m conntrack --ctdir ORIGINAL --ctorigdstport 853 -j REJECT
-A KEENPROXY_DNS_GUARD -i lan-b -s 192.0.2.9/32 -p udp --dport 53 -j RETURN
-A KEENPROXY_DNS_GUARD -i lan-b -s 192.0.2.9/32 -p udp -m conntrack --ctdir ORIGINAL --ctorigdstport 53 -j RETURN
-A KEENPROXY_DNS_GUARD -i lan-b -p udp --dport 53 -j REJECT
-A KEENPROXY_DNS_GUARD -i lan-b -p udp -m conntrack --ctdir ORIGINAL --ctorigdstport 53 -j REJECT
-A KEENPROXY_DNS_GUARD -i lan-b -s 192.0.2.9/32 -p tcp --dport 53 -j RETURN
-A KEENPROXY_DNS_GUARD -i lan-b -s 192.0.2.9/32 -p tcp -m conntrack --ctdir ORIGINAL --ctorigdstport 53 -j RETURN
-A KEENPROXY_DNS_GUARD -i lan-b -p tcp --dport 53 -j REJECT
-A KEENPROXY_DNS_GUARD -i lan-b -p tcp -m conntrack --ctdir ORIGINAL --ctorigdstport 53 -j REJECT
-A KEENPROXY_QUIC -i lan-b -s 192.0.2.4/32 -p tcp -j RETURN
-A KEENPROXY_QUIC -i lan-b -p tcp -m conntrack --ctdir ORIGINAL --ctorigdst 10.2.0.0/16 ! --ctorigdstport 53 -j DROP
-A KEENPROXY_QUIC -i lan-b -p tcp -d 10.2.0.0/16 ! --dport 53 -m conntrack --ctstate INVALID,UNTRACKED -j DROP
-A KEENPROXY_QUIC -d 10.1.0.0/16 -j RETURN
-A KEENPROXY_QUIC -d 10.0.0.0/8 -j RETURN
-A KEENPROXY_QUIC -d 203.0.113.0/24 -j RETURN
-A KEENPROXY_QUIC -s 192.0.2.7/32 -j RETURN
-A KEENPROXY_QUIC -i lan-b -s 192.0.2.6/32 -j RETURN
-A KEENPROXY_QUIC -p udp --dport 443 -m conntrack --ctstate DNAT -j RETURN
-A KEENPROXY_QUIC -i lan-a -s 198.51.100.8/32 -p udp -m udp --dport 443 -j REJECT --reject-with icmp-port-unreachable
-A KEENPROXY_QUIC -i lan-b -s 192.0.2.0/24 -p udp -m udp --dport 443 -j REJECT --reject-with icmp-port-unreachable
-A KEENPROXY_QUIC -i lan-b -s 203.0.113.0/24 -p udp -m udp --dport 443 -j REJECT --reject-with icmp-port-unreachable
-A KEENPROXY_QUIC -i lan-a -s 192.0.2.0/24 -p udp -m udp --dport 443 -j REJECT --reject-with icmp-port-unreachable
-A KEENPROXY_QUIC -i lan-a -s 203.0.113.0/24 -p udp -m udp --dport 443 -j REJECT --reject-with icmp-port-unreachable
COMMIT
`
	require.Equal(t, want, p.Render(), "restore stream mismatch")
}

func TestPlanRenderGuardOnlyWithoutParticipants(t *testing.T) {
	p := Plan{
		Mode: model.InterceptTProxy, Interfaces: []string{"scoped"}, FakeIP: true, ScopeGuardOnly: true,
		ProtectedPrefixes: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		Excluded:          []netip.Addr{netip.MustParseAddr("192.0.2.7")},
		ExcludedIngress:   []IngressSource{{IP: netip.MustParseAddr("192.0.2.6"), Interface: "scoped"}},
		OpenWrtScope: &OpenWrtScopePlan{
			Ingress: "scoped", DNSListen: netip.MustParseAddrPort("192.0.2.1:853"),
			Destinations: []netip.Prefix{netip.MustParsePrefix("10.2.0.0/16")},
		},
	}
	const want = `*nat
:KEENPROXY_DNS - [0:0]
:KEENPROXY_TCP - [0:0]
COMMIT
*mangle
:KEENPROXY_UDP - [0:0]
COMMIT
*filter
:KEENPROXY_QUIC - [0:0]
:KEENPROXY_DNS_GUARD - [0:0]
-A KEENPROXY_QUIC -d 198.18.0.0/15 -j REJECT
-A KEENPROXY_DNS_GUARD -p udp -d 192.0.2.1 --dport 853 -j REJECT
-A KEENPROXY_DNS_GUARD -p tcp -d 192.0.2.1 --dport 853 -j REJECT
-A KEENPROXY_DNS_GUARD -i scoped -p udp --dport 53 -j REJECT
-A KEENPROXY_DNS_GUARD -i scoped -p udp -m conntrack --ctdir ORIGINAL --ctorigdstport 53 -j REJECT
-A KEENPROXY_DNS_GUARD -i scoped -p tcp --dport 53 -j REJECT
-A KEENPROXY_DNS_GUARD -i scoped -p tcp -m conntrack --ctdir ORIGINAL --ctorigdstport 53 -j REJECT
-A KEENPROXY_QUIC -i scoped -p tcp -m conntrack --ctdir ORIGINAL --ctorigdst 10.2.0.0/16 ! --ctorigdstport 53 -j DROP
-A KEENPROXY_QUIC -i scoped -p tcp -d 10.2.0.0/16 ! --dport 53 -m conntrack --ctstate INVALID,UNTRACKED -j DROP
-A KEENPROXY_QUIC -s 192.0.2.7/32 -j RETURN
-A KEENPROXY_QUIC -i scoped -s 192.0.2.6/32 -j RETURN
COMMIT
`
	require.Equal(t, want, p.Render(), "restore stream mismatch")
}

func TestPlanRenderIngressOnlyRedirect(t *testing.T) {
	p := Plan{
		Mode: model.InterceptRedirect, TCPPort: 65530,
		SourcesIngress: []IngressSource{{IP: netip.MustParseAddr("198.51.100.8"), Interface: "lan-a"}},
	}
	const want = `*nat
:KEENPROXY_DNS - [0:0]
:KEENPROXY_TCP - [0:0]
-A KEENPROXY_TCP -p tcp -m tcp --dport 53 -j RETURN
-A KEENPROXY_TCP -i lan-a -s 198.51.100.8/32 -p tcp -j REDIRECT --to-ports 65530-65535
COMMIT
*filter
:KEENPROXY_QUIC - [0:0]
:KEENPROXY_DNS_GUARD - [0:0]
-A KEENPROXY_QUIC -p udp --dport 443 -m conntrack --ctstate DNAT -j RETURN
-A KEENPROXY_QUIC -i lan-a -s 198.51.100.8/32 -p udp -m udp --dport 443 -j REJECT --reject-with icmp-port-unreachable
COMMIT
`
	require.Equal(t, want, p.Render(), "restore stream mismatch")
}

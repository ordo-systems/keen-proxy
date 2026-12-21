package netfilter

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/require"
)

func nftRendererFixture() Plan {
	p := testPlan(model.InterceptTProxy)
	p.Interfaces = append(p.Interfaces, "br-guest.30")
	p.Sources = []netip.Prefix{netip.MustParsePrefix("192.168.7.0/24")}
	p.SourcesIngress = []IngressSource{{netip.MustParseAddr("198.51.100.10"), "br-guest.30"}}
	p.ExcludedIngress = []IngressSource{{netip.MustParseAddr("192.168.7.20"), "br-guest.30"}}
	p.DNSBypassSources = []netip.Addr{netip.MustParseAddr("192.168.7.88")}
	p.ProtectedPrefixes = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	p.FWMark = 0x2400
	return p
}

func TestNFTBatch(t *testing.T) {
	p := nftRendererFixture()
	batch, err := p.NFTBatch()
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(batch, "create table ip keenproxy { comment \"keenproxy-managed-v1\"; }\n"), "batch must exclusively create the owned table:\n%s", batch)
	require.NotContains(t, batch, "delete table", "batch must exclusively create the owned table")
	require.NotContains(t, batch, "add table", "batch must exclusively create the owned table")
	again, err := p.NFTBatch()
	require.NoError(t, err)
	require.Equal(t, batch, again, "same plan rendered differently")
	dns := nftTestChain(t, batch, "dns")
	nftRequireOrder(t, dns, "type nat hook prerouting priority -99; policy accept;",
		"ct direction reply return", "ct status dnat return",
		`iifname "br0" ip saddr 192.168.7.88 meta l4proto { tcp, udp } th dport 53 return`,
		`iifname "br0" meta l4proto { tcp, udp } th dport 53 redirect to :5354`,
		`iifname "br-guest.30" ip saddr 192.168.7.88 meta l4proto { tcp, udp } th dport 53 return`,
		`iifname "br-guest.30" meta l4proto { tcp, udp } th dport 53 redirect to :5354`)
	tcp := nftTestChain(t, batch, "tcp_redirect")
	nftRequireOrder(t, tcp, "type nat hook prerouting priority -98; policy accept;",
		"ct direction reply return", "ct status dnat return", "fib daddr type local return",
		"ip daddr 192.168.0.0/16 return", "ip daddr 203.0.113.0/24 return",
		"ip saddr 192.168.7.88 return", `iifname "br-guest.30" ip saddr 192.168.7.20 return`,
		"tcp dport 53 return", `iifname "br-guest.30" ip saddr 198.51.100.10 meta l4proto tcp redirect to :7901-7932`+"\n",
		`iifname "br0" ip saddr 192.168.7.0/24 meta l4proto tcp redirect to :7901-7932`+"\n",
		`iifname "br-guest.30" ip saddr 192.168.7.0/24 meta l4proto tcp redirect to :7901-7932`+"\n")
	udp := nftTestChain(t, batch, "udp_tproxy")
	nftRequireOrder(t, udp, "type filter hook prerouting priority -97; policy accept;",
		"ct direction reply return", "ct status dnat return", "fib daddr type local return",
		"ip daddr 192.168.0.0/16 return", "ip daddr 203.0.113.0/24 return",
		"ip saddr 192.168.7.88 return", `iifname "br-guest.30" ip saddr 192.168.7.20 return`,
		"udp dport { 53, 443 } return",
		`iifname "br-guest.30" ip saddr 198.51.100.10 meta l4proto udp tproxy to 127.0.0.1:7902 meta mark set meta mark | 0x2400 accept`)
	quic := nftTestChain(t, batch, "quic_guard")
	nftRequireOrder(t, quic, "type filter hook forward priority -5; policy accept;",
		"ct direction reply return", "ct status dnat return", "ip daddr 203.0.113.0/24 return",
		"ip saddr 192.168.7.88 return", `iifname "br-guest.30" ip saddr 192.168.7.20 return`,
		`iifname "br0" ip saddr 192.168.7.0/24 udp dport 443 reject with icmp type port-unreachable`)
	require.NotContains(t, quic, "192.168.0.0/16", "QUIC must use protected destinations only")
	require.NotContains(t, batch, "dns_guard_", "disabled DNS guard must not install hooks")
}

func TestNFTBatchTCPRedirectPortLimit(t *testing.T) {
	for _, tc := range []struct {
		base uint16
		want string
	}{
		{65530, "65530-65535"},
		{65535, "65535"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			p := nftRendererFixture()
			p.TCPPort = tc.base
			batch, err := p.NFTBatch()
			require.NoError(t, err)
			tcp := nftTestChain(t, batch, "tcp_redirect")
			require.Contains(t, tcp, "meta l4proto tcp redirect to :"+tc.want+"\n")
		})
	}
}

func TestNFTBatchRedirectWithoutParticipants(t *testing.T) {
	p := testPlan(model.InterceptRedirect)
	p.Sources = nil
	batch, err := p.NFTBatch()
	require.NoError(t, err)
	require.Contains(t, nftTestChain(t, batch, "dns"), "redirect to :5354", "no participants must not disable DNS")
	require.NotContains(t, batch, "udp_tproxy", "no participants must not enable application interception")
	require.NotContains(t, batch, "redirect to :7901", "no participants must not enable application interception")
	require.NotContains(t, batch, "reject", "no participants must not enable application interception")
}

func TestNFTBatchEncryptedDNS(t *testing.T) {
	p := nftRendererFixture()
	p.BlockEncryptedDNS = true
	p.DNSPort = 853
	p.DNSBypassSources = nil
	batch, err := p.NFTBatch()
	require.NoError(t, err)
	input := nftTestChain(t, batch, "dns_guard_input")
	forward := nftTestChain(t, batch, "dns_guard_forward")
	nftRequireOrder(t, input, "type filter hook input priority -5; policy accept;",
		`iifname "br0" tcp dport 853 ct direction original ct status dnat ct original proto-dst 53 return`,
		`iifname "br0" tcp dport 853 reject with icmp type port-unreachable`,
		`iifname "br0" meta l4proto tcp ct direction original ct original proto-dst 853 reject with icmp type port-unreachable`,
		`iifname "br0" udp dport 853 ct direction original ct status dnat ct original proto-dst 53 return`,
		`iifname "br0" udp dport 853 reject with icmp type port-unreachable`,
		`iifname "br0" meta l4proto udp ct direction original ct original proto-dst 853 reject with icmp type port-unreachable`)
	nftRequireOrder(t, forward, "type filter hook forward priority -6; policy accept;",
		`iifname "br0" tcp dport 853 reject with icmp type port-unreachable`,
		`iifname "br0" meta l4proto tcp ct direction original ct original proto-dst 853 reject with icmp type port-unreachable`,
		`iifname "br0" udp dport 853 reject with icmp type port-unreachable`,
		`iifname "br0" meta l4proto udp ct direction original ct original proto-dst 853 reject with icmp type port-unreachable`)
	require.NotContains(t, forward, "return", "only locally delivered plaintext DNS may use port 853")
}

func TestNFTBatchRejectsUnsafePlans(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*Plan)
	}{
		{"fakeip", func(p *Plan) { p.FakeIP = true }},
		{"scope", func(p *Plan) { p.OpenWrtScope = &OpenWrtScopePlan{} }},
		{"scope fence", func(p *Plan) { p.ScopeGuardOnly = true }},
		{"mode", func(p *Plan) { p.Mode = "nft" }},
		{"DNS port", func(p *Plan) { p.DNSPort = 0 }},
		{"TCP port", func(p *Plan) { p.TCPPort = 0 }},
		{"UDP port", func(p *Plan) { p.UDPPort = 0 }},
		{"mark", func(p *Plan) { p.FWMark = 0 }},
		{"ingress injection", func(p *Plan) { p.Interfaces[0] = "br0\"\n# injected" }},
		{"ingress wildcard", func(p *Plan) { p.Interfaces[0] = "br*" }},
		{"ingress escape", func(p *Plan) { p.SourcesIngress[0].Interface = "br\\" }},
		{"scoped exclude", func(p *Plan) { p.ExcludedIngress[0].Interface = " " }},
		{"IPv6 source", func(p *Plan) { p.Sources[0] = netip.MustParsePrefix("::/64") }},
		{"invalid DNS bypass", func(p *Plan) { p.DNSBypassSources[0] = netip.Addr{} }},
		{"invalid scoped source", func(p *Plan) { p.SourcesIngress[0].IP = netip.Addr{} }},
		{"IPv6 scoped exclude", func(p *Plan) { p.ExcludedIngress[0].IP = netip.IPv6Loopback() }},
		{"IPv6 bypass prefix", func(p *Plan) { p.Bypass[0] = netip.MustParsePrefix("::/64") }},
		{"invalid protected prefix", func(p *Plan) { p.ProtectedPrefixes[0] = netip.Prefix{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := nftRendererFixture()
			tc.edit(&p)
			batch, err := p.NFTBatch()
			require.Error(t, err, "unsafe plan returned a usable batch")
			require.Empty(t, batch, "unsafe plan returned a usable batch")
		})
	}
}

func nftTestChain(t *testing.T, batch, name string) string {
	t.Helper()
	var chain strings.Builder
	rulePrefix := "add rule ip keenproxy " + name + " "
	chainPrefix := "add chain ip keenproxy " + name + " "
	for line := range strings.SplitSeq(batch, "\n") {
		if strings.HasPrefix(line, chainPrefix) {
			chain.WriteString(line[len(chainPrefix):] + "\n")
		} else if strings.HasPrefix(line, rulePrefix) {
			chain.WriteString(line[len(rulePrefix):] + "\n")
		}
	}
	require.NotZero(t, chain.Len(), "missing chain %s:\n%s", name, batch)
	return chain.String()
}

func nftRequireOrder(t *testing.T, text string, lines ...string) {
	t.Helper()
	for _, line := range lines {
		_, rest, found := strings.Cut(text, line)
		require.True(t, found, "missing or out-of-order rule %q in:\n%s", line, text)
		text = rest
	}
}

func TestNFTBatchValidationErrors(t *testing.T) {
	ipv6 := netip.MustParseAddr("2001:db8::1")
	mapped := netip.MustParseAddr("::ffff:192.0.2.1")
	prefix6 := netip.MustParsePrefix("2001:db8::/32")
	invalidPrefix := netip.PrefixFrom(netip.MustParseAddr("192.0.2.1"), 33)

	for _, tt := range []struct {
		name string
		edit func(*Plan)
		want string
	}{
		{"scope guard only", func(p *Plan) { p.ScopeGuardOnly = true }, "nftables does not support openwrt_scope"},
		{"unsupported mode", func(p *Plan) { p.Mode = "nft" }, "invalid nftables interception mode"},
		{"DNS port with interfaces only", func(p *Plan) {
			*p = Plan{Mode: model.InterceptRedirect, Interfaces: []string{"lan0"}}
		}, "missing nftables REDIRECT port"},
		{"TCP port with prefix sources only", func(p *Plan) {
			*p = Plan{Mode: model.InterceptRedirect, Sources: p.Sources}
		}, "missing nftables REDIRECT port"},
		{"TCP port with ingress sources only", func(p *Plan) {
			*p = Plan{Mode: model.InterceptRedirect, SourcesIngress: p.SourcesIngress}
		}, "missing nftables REDIRECT port"},
		{"UDP port without participants", func(p *Plan) {
			*p = Plan{Mode: model.InterceptTProxy, FWMark: 1}
		}, "missing nftables TPROXY port or mark"},
		{"mark without participants", func(p *Plan) {
			*p = Plan{Mode: model.InterceptTProxy, UDPPort: 1}
		}, "missing nftables TPROXY port or mark"},
		{"bypass wildcard", func(p *Plan) { p.InterceptionBypass[1].Interface = "lan*" }, "invalid nftables interception bypass"},
		{"bypass source family", func(p *Plan) { p.InterceptionBypass[1].Source = prefix6 }, "invalid nftables interception bypass"},
		{"bypass destination family", func(p *Plan) { p.InterceptionBypass[1].Destination = prefix6 }, "invalid nftables interception bypass"},
		{"empty interface", func(p *Plan) { p.Interfaces[1] = "" }, `invalid nftables interface ""`},
		{"sixteen-byte interface", func(p *Plan) { p.Interfaces[1] = "abcdefghijklmnop" }, `invalid nftables interface "abcdefghijklmnop"`},
		{"interface space", func(p *Plan) { p.Interfaces[1] = "lan " }, `invalid nftables interface "lan "`},
		{"interface non-ASCII", func(p *Plan) { p.Interfaces[1] = "lan\u00e9" }, `invalid nftables interface "lan` + "\u00e9" + `"`},
		{"interface quote", func(p *Plan) { p.Interfaces[1] = `lan"` }, `invalid nftables interface "lan\""`},
		{"interface backslash", func(p *Plan) { p.Interfaces[1] = `lan\` }, `invalid nftables interface "lan\\"`},
		{"interface wildcard", func(p *Plan) { p.Interfaces[1] = "lan*" }, `invalid nftables interface "lan*"`},
		{"ingress source family", func(p *Plan) { p.SourcesIngress[0].IP = mapped }, "invalid nftables ingress source"},
		{"ingress source wildcard", func(p *Plan) { p.SourcesIngress[0].Interface = "lan*" }, "invalid nftables ingress source"},
		{"ingress exclusion family", func(p *Plan) { p.ExcludedIngress[0].IP = ipv6 }, "invalid nftables ingress source"},
		{"ingress exclusion interface", func(p *Plan) { p.ExcludedIngress[0].Interface = "" }, "invalid nftables ingress source"},
		{"global exclusion family", func(p *Plan) { p.Excluded = append(p.Excluded, ipv6) }, "invalid nftables IPv4 source address"},
		{"DNS bypass address family", func(p *Plan) { p.DNSBypassSources = append(p.DNSBypassSources, mapped) }, "invalid nftables IPv4 source address"},
		{"source prefix family", func(p *Plan) { p.Sources = append(p.Sources, prefix6) }, "invalid nftables IPv4 prefix"},
		{"bypass prefix family", func(p *Plan) { p.Bypass = append(p.Bypass, prefix6) }, "invalid nftables IPv4 prefix"},
		{"protected prefix length", func(p *Plan) {
			p.ProtectedPrefixes = append(p.ProtectedPrefixes, invalidPrefix)
		}, "invalid nftables IPv4 prefix"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := nftValidationFixture()
			tt.edit(&p)
			requireNFTBatchError(t, p, tt.want)
		})
	}
}

func TestNFTBatchValidationErrorPrecedence(t *testing.T) {
	p := nftValidationFixture()
	p.FakeIP = true
	p.OpenWrtScope = &OpenWrtScopePlan{}
	p.Mode = "nft"
	p.TCPPort, p.UDPPort = 0, 0
	p.InterceptionBypass[1].Interface = "lan*"
	p.Interfaces = append(p.Interfaces, "bad*", "other*")
	p.ExcludedIngress[0].Interface = ""
	p.DNSBypassSources = append(p.DNSBypassSources, netip.Addr{})
	p.ProtectedPrefixes = append(p.ProtectedPrefixes, netip.Prefix{})

	for _, step := range []struct {
		want   string
		repair func()
	}{
		{"nftables does not support fake_ip", func() { p.FakeIP = false }},
		{"nftables does not support openwrt_scope", func() { p.OpenWrtScope = nil }},
		{"invalid nftables interception mode", func() { p.Mode = model.InterceptTProxy }},
		{"missing nftables REDIRECT port", func() { p.TCPPort = 7901 }},
		{"missing nftables TPROXY port or mark", func() { p.UDPPort = 7902 }},
		{"invalid nftables interception bypass", func() { p.InterceptionBypass[1].Interface = "br-guest.30" }},
		{`invalid nftables interface "bad*"`, func() { p.Interfaces = p.Interfaces[:2] }},
		{"invalid nftables ingress source", func() { p.ExcludedIngress[0].Interface = "br-guest.30" }},
		{"invalid nftables IPv4 source address", func() { p.DNSBypassSources = p.DNSBypassSources[:1] }},
		{"invalid nftables IPv4 prefix", func() { p.ProtectedPrefixes = p.ProtectedPrefixes[:1] }},
	} {
		requireNFTBatchError(t, p, step.want)
		step.repair()
	}
}

func TestNFTBatchValidationBoundaries(t *testing.T) {
	t.Run("empty redirect needs no ports", func(t *testing.T) {
		p := Plan{Mode: model.InterceptRedirect}
		batch, err := p.NFTBatch()
		require.NoError(t, err)
		const want = `create table ip keenproxy { comment "keenproxy-managed-v1"; }
add chain ip keenproxy dns { type nat hook prerouting priority -99; policy accept; }
add rule ip keenproxy dns ct direction reply return
add rule ip keenproxy dns ct status dnat return
add chain ip keenproxy tcp_redirect { type nat hook prerouting priority -98; policy accept; }
add chain ip keenproxy quic_guard { type filter hook forward priority -5; policy accept; }
`
		require.Equal(t, want, batch)
	})
	t.Run("DNS-only redirect needs no application ports", func(t *testing.T) {
		p := Plan{Mode: model.InterceptRedirect, Interfaces: []string{"l"}, DNSPort: 1}
		batch, err := p.NFTBatch()
		require.NoError(t, err)
		dns := nftTestChain(t, batch, "dns")
		require.Contains(t, dns, `iifname "l" meta l4proto { tcp, udp } th dport 53 redirect to :1`+"\n", "missing DNS redirect on one-byte interface")
	})
	t.Run("ingress-only redirect needs no LAN DNS port", func(t *testing.T) {
		p := Plan{Mode: model.InterceptRedirect, TCPPort: 65535, SourcesIngress: []IngressSource{
			{IP: netip.MustParseAddr("192.0.2.10"), Interface: "abcdefghijklmno"},
		}}
		batch, err := p.NFTBatch()
		require.NoError(t, err)
		tcp := nftTestChain(t, batch, "tcp_redirect")
		require.Contains(t, tcp, `iifname "abcdefghijklmno" ip saddr 192.0.2.10 meta l4proto tcp redirect to :65535`+"\n", "want TCP interception")
		require.NotContains(t, batch, "th dport 53 redirect", "want no LAN DNS redirect")
		require.NotContains(t, batch, "udp_tproxy", "want no TPROXY")
	})
	t.Run("scoped and unscoped bypass precede interception", func(t *testing.T) {
		p := nftValidationFixture()
		p.Interfaces = []string{"!", "~", "br-guest.30"}
		batch, err := p.NFTBatch()
		require.NoError(t, err)
		nftRequireOrder(t, nftTestChain(t, batch, "dns"), `iifname "!"`, `iifname "~"`, `iifname "br-guest.30"`)
		nftRequireOrder(t, nftTestChain(t, batch, "tcp_redirect"),
			"ip saddr 192.0.2.0/24 ip daddr 203.0.113.0/24 return\n",
			`iifname "br-guest.30" ip saddr 198.51.100.0/24 ip daddr 203.0.113.0/24 return`+"\n",
			`iifname "br-guest.30" ip saddr 198.51.100.10 meta l4proto tcp redirect`)
	})
}

func nftValidationFixture() Plan {
	p := nftRendererFixture()
	dst := netip.MustParsePrefix("203.0.113.0/24")
	p.InterceptionBypass = []model.BypassMatch{
		{Protocol: "tcp", Source: netip.MustParsePrefix("192.0.2.0/24"), Destination: dst},
		{Interface: "br-guest.30", Protocol: "tcp", Source: netip.MustParsePrefix("198.51.100.0/24"), Destination: dst},
	}
	return p
}

func requireNFTBatchError(t *testing.T, p Plan, want string) {
	t.Helper()
	batch, err := p.NFTBatch()
	require.Empty(t, batch)
	require.EqualError(t, err, want)
}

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

package netfilter

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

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
		if err != nil {
			t.Fatal(err)
		}
		const want = `create table ip keenproxy { comment "keenproxy-managed-v1"; }
add chain ip keenproxy dns { type nat hook prerouting priority -99; policy accept; }
add rule ip keenproxy dns ct direction reply return
add rule ip keenproxy dns ct status dnat return
add chain ip keenproxy tcp_redirect { type nat hook prerouting priority -98; policy accept; }
add chain ip keenproxy quic_guard { type filter hook forward priority -5; policy accept; }
`
		if batch != want {
			t.Fatalf("batch:\n%s\nwant:\n%s", batch, want)
		}
	})
	t.Run("DNS-only redirect needs no application ports", func(t *testing.T) {
		p := Plan{Mode: model.InterceptRedirect, Interfaces: []string{"l"}, DNSPort: 1}
		batch, err := p.NFTBatch()
		if err != nil {
			t.Fatal(err)
		}
		dns := nftTestChain(t, batch, "dns")
		if !strings.Contains(dns, `iifname "l" meta l4proto { tcp, udp } th dport 53 redirect to :1`+"\n") {
			t.Fatalf("missing DNS redirect on one-byte interface:\n%s", dns)
		}
	})
	t.Run("ingress-only redirect needs no LAN DNS port", func(t *testing.T) {
		p := Plan{Mode: model.InterceptRedirect, TCPPort: 65535, SourcesIngress: []IngressSource{
			{IP: netip.MustParseAddr("192.0.2.10"), Interface: "abcdefghijklmno"},
		}}
		batch, err := p.NFTBatch()
		if err != nil {
			t.Fatal(err)
		}
		tcp := nftTestChain(t, batch, "tcp_redirect")
		if !strings.Contains(tcp, `iifname "abcdefghijklmno" ip saddr 192.0.2.10 meta l4proto tcp redirect to :65535`+"\n") ||
			strings.Contains(batch, "th dport 53 redirect") || strings.Contains(batch, "udp_tproxy") {
			t.Fatalf("want only TCP interception, no LAN DNS redirect or TPROXY:\n%s", batch)
		}
	})
	t.Run("scoped and unscoped bypass precede interception", func(t *testing.T) {
		p := nftValidationFixture()
		p.Interfaces = []string{"!", "~", "br-guest.30"}
		batch, err := p.NFTBatch()
		if err != nil {
			t.Fatal(err)
		}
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
	if err == nil || err.Error() != want || batch != "" {
		t.Fatalf("NFTBatch() = (%q, %v), want empty batch and error %q", batch, err, want)
	}
}

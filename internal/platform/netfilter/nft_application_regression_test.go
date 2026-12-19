package netfilter

import (
	"maps"
	"net/netip"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestNFTBatchApplicationOrderAndStatus(t *testing.T) {
	prefix := netip.MustParsePrefix
	addr := netip.MustParseAddr
	p := Plan{
		Mode:       model.InterceptTProxy,
		Interfaces: []string{"lan-b", "lan-a"},
		DNSPort:    5354, TCPPort: 7901, UDPPort: 7902, FWMark: 0x2400,
		Bypass:            []netip.Prefix{prefix("203.0.113.72/26")},
		ProtectedPrefixes: []netip.Prefix{prefix("203.0.113.9/27")},
		Excluded:          []netip.Addr{addr("192.0.2.18")},
		ExcludedIngress:   []IngressSource{{IP: addr("198.51.100.35"), Interface: "lan-a"}},
		SourcesIngress:    []IngressSource{{IP: addr("192.0.2.55"), Interface: "lan-a"}},
		Sources:           []netip.Prefix{prefix("192.0.2.19/28"), prefix("198.51.100.35/28")},
		InterceptionBypass: []model.BypassMatch{
			{Protocol: "tcp", Source: prefix("192.0.2.20/32"), Destination: prefix("203.0.113.145/32")},
			{Interface: "lan-a", Protocol: "udp", Source: prefix("198.51.100.36/32"), Destination: prefix("203.0.113.146/32")},
			{Interface: "lan-b", Protocol: "tcp", Source: prefix("192.0.2.21/32"), Destination: prefix("203.0.113.147/32")},
			{Protocol: "udp", Source: prefix("198.51.100.37/32"), Destination: prefix("203.0.113.148/32")},
		},
	}
	empty := p
	empty.Sources, empty.SourcesIngress = nil, nil

	const (
		tcpHook   = "{ type nat hook prerouting priority -98; policy accept; }\n"
		udpHook   = "{ type filter hook prerouting priority -97; policy accept; }\n"
		quicHook  = "{ type filter hook forward priority -5; policy accept; }\n"
		conntrack = `ct direction reply return
ct status dnat return
`
		interceptionReturns = `fib daddr type local return
ip daddr 203.0.113.64/26 return
`
		commonReturns = `ip daddr 203.0.113.0/27 return
ip saddr 192.0.2.18 return
iifname "lan-a" ip saddr 198.51.100.35 return
`
		tcpReturns = `tcp dport 53 return
ip saddr 192.0.2.20/32 ip daddr 203.0.113.145/32 return
iifname "lan-b" ip saddr 192.0.2.21/32 ip daddr 203.0.113.147/32 return
`
		udpReturns = `udp dport { 53, 443 } return
iifname "lan-a" ip saddr 198.51.100.36/32 ip daddr 203.0.113.146/32 return
ip saddr 198.51.100.37/32 ip daddr 203.0.113.148/32 return
`
		participantRules = `iifname "lan-a" ip saddr 192.0.2.55 ACTION
iifname "lan-b" ip saddr 192.0.2.16/28 ACTION
iifname "lan-b" ip saddr 198.51.100.32/28 ACTION
iifname "lan-a" ip saddr 192.0.2.16/28 ACTION
iifname "lan-a" ip saddr 198.51.100.32/28 ACTION
`
	)
	t.Run("with participants", func(t *testing.T) {
		batch, err := p.NFTBatch()
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name, want string
		}{
			{"tcp_redirect", tcpHook + conntrack + interceptionReturns + commonReturns + tcpReturns +
				strings.ReplaceAll(participantRules, "ACTION", "meta l4proto tcp redirect to :7901-7932")},
			{"udp_tproxy", udpHook + conntrack + interceptionReturns + commonReturns + udpReturns +
				strings.ReplaceAll(participantRules, "ACTION", "meta l4proto udp tproxy to 127.0.0.1:7902 meta mark set meta mark | 0x2400 accept")},
			{"quic_guard", quicHook + conntrack + commonReturns +
				strings.ReplaceAll(participantRules, "ACTION", "udp dport 443 reject with icmp type port-unreachable")},
		} {
			if got := nftTestChain(t, batch, tc.name); got != tc.want {
				t.Errorf("%s rendered:\n%s\nwant:\n%s", tc.name, got, tc.want)
			}
		}
	})
	t.Run("without participants", func(t *testing.T) {
		batch, err := empty.NFTBatch()
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name, hook string
		}{
			{"tcp_redirect", tcpHook},
			{"udp_tproxy", udpHook},
			{"quic_guard", quicHook},
		} {
			if got := nftTestChain(t, batch, tc.name); got != tc.hook {
				t.Errorf("%s rendered rules without participants:\n%s\nwant only:\n%s", tc.name, got, tc.hook)
			}
		}
	})
	t.Run("one ingress participant", func(t *testing.T) {
		ingressOnly := Plan{
			Mode:           model.InterceptRedirect,
			TCPPort:        65535,
			SourcesIngress: []IngressSource{{IP: addr("192.0.2.55"), Interface: "lan-a"}},
		}
		batch, err := ingressOnly.NFTBatch()
		if err != nil {
			t.Fatal(err)
		}
		want := tcpHook + conntrack + "fib daddr type local return\n" + "tcp dport 53 return\n" +
			"iifname \"lan-a\" ip saddr 192.0.2.55 meta l4proto tcp redirect to :65535\n"
		if got := nftTestChain(t, batch, "tcp_redirect"); got != want {
			t.Errorf("tcp_redirect rendered:\n%s\nwant:\n%s", got, want)
		}
	})
	t.Run("stale live application rules", func(t *testing.T) {
		dnsPrio, tcpPrio, udpPrio, quicPrio := -99, -98, -97, -5
		staleRule := [][]nftExpr{{{"return": nil}}}
		live := nftLiveHooks{
			chains: map[string]nftLiveChain{
				"dns":          {Type: "nat", Hook: "prerouting", Prio: &dnsPrio, Policy: "accept"},
				"tcp_redirect": {Type: "nat", Hook: "prerouting", Prio: &tcpPrio, Policy: "accept"},
				"udp_tproxy":   {Type: "filter", Hook: "prerouting", Prio: &udpPrio, Policy: "accept"},
				"quic_guard":   {Type: "filter", Hook: "forward", Prio: &quicPrio, Policy: "accept"},
			},
			rules: map[string][][]nftExpr{
				"tcp_redirect": staleRule, "udp_tproxy": staleRule, "quic_guard": staleRule,
			},
		}
		for _, fixture := range []struct {
			name string
			plan Plan
		}{{"with participants", p}, {"without participants", empty}} {
			t.Run(fixture.name, func(t *testing.T) {
				wantChains, err := fixture.plan.nftChains()
				if err != nil {
					t.Fatal(err)
				}
				for _, tc := range []struct {
					exact bool
					want  map[string]bool
				}{
					{true, map[string]bool{"dns": false, "tcp_redirect": false, "udp_tproxy": false, "quic_guard": false}},
					{false, map[string]bool{"dns": false, "tcp_redirect": true, "udp_tproxy": true, "quic_guard": true}},
				} {
					got := make(map[string]bool)
					if err := live.markActive(wantChains, got, tc.exact); err != nil || !maps.Equal(got, tc.want) {
						t.Errorf("exact=%t hook status = (%v, %v); want (%v, nil)", tc.exact, got, err, tc.want)
					}
				}
			})
		}
	})
}

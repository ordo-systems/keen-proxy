package netfilter

import (
	"net/netip"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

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
	if got := p.Render(); got != want {
		t.Fatalf("restore stream mismatch:\ngot:\n%swant:\n%s", got, want)
	}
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
	if got := p.Render(); got != want {
		t.Fatalf("restore stream mismatch:\ngot:\n%swant:\n%s", got, want)
	}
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
	if got := p.Render(); got != want {
		t.Fatalf("restore stream mismatch:\ngot:\n%swant:\n%s", got, want)
	}
}

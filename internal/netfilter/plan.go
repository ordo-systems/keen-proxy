// Package netfilter renders and applies kernel traffic interception rules.
//
// Rules use dedicated KEENPROXY_* chains loaded with iptables-restore --noflush
// atomically per table. Built-in chain jumps are installed idempotently, so
// Apply can restore rules after NDM rebuilds without touching unrelated rules.
package netfilter

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

const (
	ChainDNSGuard = "KEENPROXY_DNS_GUARD"
	ChainDNS      = "KEENPROXY_DNS"  // nat: LAN client DNS to the keenProxy frontend
	ChainTCP      = "KEENPROXY_TCP"  // nat: participating TCP to sing-box redirect inbound
	ChainUDP      = "KEENPROXY_UDP"  // mangle: participating UDP to sing-box TPROXY inbound
	ChainQUIC     = "KEENPROXY_QUIC" // filter: reject QUIC to encourage TCP fallback
)

// Plan contains interception inputs produced by internal/compile.
type Plan struct {
	Backend           string
	FakeIP            bool // Reserve the synthetic pool from ordinary forwarding.
	BlockEncryptedDNS bool
	Mode              model.InterceptMode
	Interfaces        []string // eligible client ingress interfaces, primary first
	DNSPort           uint16
	TCPPort           uint16
	UDPPort           uint16
	FWMark            uint32
	// DNSBypassSources exempts only LAN TCP/UDP destination port 53.
	DNSBypassSources []netip.Addr
	// Sources lists participating global prefixes and SourcesIngress lists
	// participating learned hosts scoped to their observed ingress.
	Sources        []netip.Prefix
	SourcesIngress []IngressSource
	// Excluded bypasses individual devices inside Sources (off mode).
	Excluded []netip.Addr
	// ExcludedIngress bypasses application interception only for these ingress/IP
	// pairs. Clients sharing one IPv4 on the same interface cannot be distinguished.
	ExcludedIngress []IngressSource
	// Bypass lists IPv4 destinations excluded from TCP REDIRECT and UDP TPROXY.
	Bypass []netip.Prefix
	// InterceptionBypass never applies to DNS, QUIC or forwarding guards.
	InterceptionBypass []model.BypassMatch
	// ProtectedPrefixes also bypass QUIC rejection so the router's own
	// forwarding policy governs these destinations.
	ProtectedPrefixes []netip.Prefix
	OpenWrtScope      *OpenWrtScopePlan
	ScopeGuardOnly    bool // keep the scope fenced without admitting traffic to its listeners
}

// OpenWrtScopePlan is the dedicated IPv4 DNS and TCP inlet for one OpenWrt ingress.
type OpenWrtScopePlan struct {
	Ingress         string
	DNSListen       netip.AddrPort
	TCPPort         uint16
	ReplyMark       uint32
	Destinations    []netip.Prefix
	ExcludedSources []netip.Prefix // ordinary OFF/FULL exceptions for application TCP
}

// IngressSource identifies a source address on one client-facing interface.
type IngressSource struct {
	IP        netip.Addr
	Interface string
}

// SourceCount counts global and ingress-scoped interception sources.
func (p Plan) SourceCount() int { return len(p.Sources) + len(p.SourcesIngress) }

// InterfaceRuleCount counts the ingress-interface-scoped rules and the scoped
// DNS listener's fallback rules without rendering them. Compile uses it to
// enforce the multi-interface firewall rule budget after address resolution.
func (p Plan) InterfaceRuleCount() int {
	interfaces := len(p.Interfaces)
	n := interfaces * (2 + 2*len(p.DNSBypassSources)) // two DNS redirects and two returns per bypass address and interface
	if scope := p.OpenWrtScope; scope != nil {
		if slices.Contains(p.Interfaces, scope.Ingress) {
			n -= 2 + 2*len(p.DNSBypassSources) // no ordinary DNS redirect on this ingress
		}
		n += 6 + 4*len(p.DNSBypassSources) // two listener rejects and four original/current DNS guards
		if !p.ScopeGuardOnly {
			n += 2 // scoped DNAT exception
		}
		n += 2*len(scope.Destinations) + len(scope.ExcludedSources)
	}
	if p.BlockEncryptedDNS {
		n += 4 * interfaces // port 853 rejections before and after conntrack
		if p.DNSPort == 853 {
			ordinary := interfaces
			if p.OpenWrtScope != nil && slices.Contains(p.Interfaces, p.OpenWrtScope.Ingress) {
				ordinary--
			}
			n += 4 * ordinary // DNS guard exceptions and corresponding FORWARD rejects
		}
	}
	if p.SourceCount() == 0 {
		return n + len(p.ExcludedIngress) // only the unconditional QUIC source returns remain
	}
	chains := 2 // TCP and QUIC
	if p.Mode == model.InterceptTProxy {
		chains++ // UDP
	}
	n += (interfaces*len(p.Sources) + len(p.SourcesIngress)) * chains
	n += model.ScopedBypassCount(p.InterceptionBypass, p.Mode)
	return n + len(p.ExcludedIngress)*chains
}

// Jump connects a built-in chain to an owned interception chain.
type Jump struct {
	Table, From, To string
}

// DefaultBypass returns private, special-purpose, and multicast IPv4 ranges.
func DefaultBypass() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// Jumps returns installation order; each jump is inserted at the head of its chain.
func (p Plan) Jumps() []Jump {
	j := []Jump{
		{"nat", "PREROUTING", ChainTCP},
		{"nat", "PREROUTING", ChainDNS},
		forwardToQUIC,
	}
	// Always present so toggling the guard cannot leave an orphan INPUT jump.
	j = append(j, Jump{"filter", "INPUT", ChainDNSGuard}, Jump{"filter", "FORWARD", ChainDNSGuard})
	if p.Mode == model.InterceptTProxy {
		j = append(j, Jump{"mangle", "PREROUTING", ChainUDP})
	}
	return j
}

// tcpRedirectPorts formats the inclusive listener range for both firewall backends.
func (p Plan) tcpRedirectPorts() string {
	ports := strconv.Itoa(int(p.TCPPort))
	if last := model.TCPRedirectLastPort(p.TCPPort); last != p.TCPPort {
		ports += "-" + strconv.Itoa(int(last))
	}
	return ports
}

// Render builds iptables-restore --noflush input. Declaring a chain
// (":NAME - [0:0]") creates or flushes it without altering other chains.
func (p Plan) Render() string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	hasSources := p.SourceCount() > 0
	p.writeNAT(w, hasSources)
	if p.Mode == model.InterceptTProxy {
		p.writeMangle(w, hasSources)
	}
	p.writeFilter(w, hasSources)
	return b.String()
}

type restoreLine func(format string, args ...any)

func (p Plan) writeNAT(w restoreLine, hasSources bool) {
	w("*nat")
	w(":%s - [0:0]", ChainDNS)
	w(":%s - [0:0]", ChainTCP)
	p.writeDNSRedirects(w)
	if hasSources {
		p.writeDestinationReturns(w, ChainTCP, p.Bypass)
		p.writeSourceReturns(w, ChainTCP)
		// Port 53 belongs to the DNS chain even if TCP's PREROUTING jump comes first.
		w("-A %s -p tcp -m tcp --dport 53 -j RETURN", ChainTCP)
		ports := p.tcpRedirectPorts()
		p.writeProtocolBypass(w, ChainTCP, "tcp")
		p.forEachRenderSource(func(in, source string) {
			w("-A %s -i %s -s %s -p tcp -j REDIRECT --to-ports %s", ChainTCP, in, source, ports)
		})
	}
	w("COMMIT")
}

// isScopedIngress identifies the DNS inlet served by the separate OpenWrt table.
func (p Plan) isScopedIngress(in string) bool {
	return p.OpenWrtScope != nil && in == p.OpenWrtScope.Ingress
}

func (p Plan) writeDNSRedirects(w restoreLine) {
	for _, in := range p.Interfaces {
		// The separate OpenWrt table DNATs this DNS inlet before ordinary nat.
		// Falling back to the ordinary redirect would leak the scoped queries.
		if p.isScopedIngress(in) {
			continue
		}
		for _, source := range p.DNSBypassSources {
			src := host(source)
			for _, proto := range []string{"udp", "tcp"} {
				w("-A %s -i %s -s %s -p %s -m %s --dport 53 -j RETURN", ChainDNS, in, src, proto, proto)
			}
		}
		for _, proto := range []string{"udp", "tcp"} {
			w("-A %s -i %s -p %s -m %s --dport 53 -j REDIRECT --to-ports %d", ChainDNS, in, proto, proto, p.DNSPort)
		}
	}
}

func (p Plan) writeMangle(w restoreLine, hasSources bool) {
	w("*mangle")
	w(":%s - [0:0]", ChainUDP)
	if hasSources {
		mark := fmt.Sprintf("0x%x/0x%x", p.FWMark, p.FWMark)
		p.writeDestinationReturns(w, ChainUDP, p.Bypass)
		w("-A %s -p udp -m udp --dport 53 -j RETURN", ChainUDP)
		w("-A %s -p udp -m udp --dport 443 -j RETURN", ChainUDP) // QUIC is rejected in the filter table
		p.writeSourceReturns(w, ChainUDP)
		// A reply to a port forward must reach native reverse NAT.
		w("-A %s -p udp -m conntrack --ctstate DNAT --ctdir REPLY -j RETURN", ChainUDP)
		p.writeProtocolBypass(w, ChainUDP, "udp")
		p.forEachRenderSource(func(in, source string) {
			w("-A %s -i %s -s %s -p udp -j TPROXY --on-port %d --on-ip 127.0.0.1 --tproxy-mark %s",
				ChainUDP, in, source, p.UDPPort, mark)
		})
	}
	w("COMMIT")
}

func (p Plan) writeFilter(w restoreLine, hasSources bool) {
	w("*filter")
	w(":%s - [0:0]", ChainQUIC)
	w(":%s - [0:0]", ChainDNSGuard)
	if p.FakeIP {
		// Successfully intercepted traffic goes to INPUT, not FORWARD. Never
		// forward stale synthetic destinations from a now-excluded client.
		w("-A %s %s", ChainQUIC, strings.Join(fakeIPPoolReject(), " "))
	}
	if scope := p.OpenWrtScope; scope != nil {
		p.writeScopeListenerGuard(w, scope)
		p.writeEncryptedDNSGuard(w)
		p.writeScopeFallback(w, scope)
	} else {
		p.writeEncryptedDNSGuard(w)
	}
	p.writeQUICRejects(w, hasSources)
	w("COMMIT")
}

const originalDNS = "-m conntrack --ctdir ORIGINAL --ctorigdstport 53"

// writeScopeListenerGuard fences the listener even without the nft scope table.
// The scoped DNS DNAT exception precedes both endpoint and general port 853 rejects.
func (p Plan) writeScopeListenerGuard(w restoreLine, scope *OpenWrtScopePlan) {
	for _, proto := range []string{"udp", "tcp"} {
		if !p.ScopeGuardOnly {
			w("-A %s -i %s -p %s -d %s --dport %d %s --ctstate DNAT -j RETURN",
				ChainDNSGuard, scope.Ingress, proto, scope.DNSListen.Addr(), scope.DNSListen.Port(), originalDNS)
		}
		w("-A %s -p %s -d %s --dport %d -j REJECT",
			ChainDNSGuard, proto, scope.DNSListen.Addr(), scope.DNSListen.Port())
	}
}

func (p Plan) writeEncryptedDNSGuard(w restoreLine) {
	if !p.BlockEncryptedDNS {
		return
	}
	for _, in := range p.Interfaces {
		allowRedirect := p.DNSPort == 853 && !p.isScopedIngress(in)
		for _, proto := range []string{"tcp", "udp"} {
			if allowRedirect {
				// DNSGuard serves INPUT and FORWARD. Only the router may
				// receive a plaintext port 53 redirect to port 853.
				w("-A %s -i %s -p %s --dport 853 %s --ctstate DNAT -j RETURN",
					ChainDNSGuard, in, proto, originalDNS)
				w("-A %s -i %s -p %s --dport 853 %s --ctstate DNAT -j REJECT",
					ChainQUIC, in, proto, originalDNS)
			}
			w("-A %s -i %s -p %s --dport 853 -j REJECT", ChainDNSGuard, in, proto)
			w("-A %s -i %s -p %s -m conntrack --ctdir ORIGINAL --ctorigdstport 853 -j REJECT", ChainDNSGuard, in, proto)
		}
	}
}

// writeScopeFallback keeps DNS and application TCP fenced if the nft scope table is lost.
func (p Plan) writeScopeFallback(w restoreLine, scope *OpenWrtScopePlan) {
	for _, proto := range []string{"udp", "tcp"} {
		for _, source := range p.DNSBypassSources {
			src := host(source)
			w("-A %s -i %s -s %s -p %s --dport 53 -j RETURN", ChainDNSGuard, scope.Ingress, src, proto)
			w("-A %s -i %s -s %s -p %s %s -j RETURN", ChainDNSGuard, scope.Ingress, src, proto, originalDNS)
		}
		w("-A %s -i %s -p %s --dport 53 -j REJECT", ChainDNSGuard, scope.Ingress, proto)
		w("-A %s -i %s -p %s %s -j REJECT", ChainDNSGuard, scope.Ingress, proto, originalDNS)
	}
	// Properly intercepted TCP goes to INPUT, not this FORWARD-only chain.
	for _, source := range scope.ExcludedSources {
		w("-A %s -i %s -s %s -p tcp -j RETURN", ChainQUIC, scope.Ingress, source)
	}
	for _, dest := range scope.Destinations {
		w("-A %s -i %s -p tcp -m conntrack --ctdir ORIGINAL --ctorigdst %s ! --ctorigdstport 53 -j DROP", ChainQUIC, scope.Ingress, dest)
		w("-A %s -i %s -p tcp -d %s ! --dport 53 -m conntrack --ctstate INVALID,UNTRACKED -j DROP", ChainQUIC, scope.Ingress, dest)
	}
}

func (p Plan) writeQUICRejects(w restoreLine, hasSources bool) {
	if !hasSources {
		p.writeSourceReturns(w, ChainQUIC)
		return
	}
	p.writeDestinationReturns(w, ChainQUIC, nil)
	p.writeSourceReturns(w, ChainQUIC)
	// FORWARD sees the translated destination. Leave both directions of
	// native port forwards (including hairpin) to the router firewall.
	w("-A %s -p udp --dport 443 -m conntrack --ctstate DNAT -j RETURN", ChainQUIC)
	p.forEachRenderSource(func(in, source string) {
		w("-A %s -i %s -s %s -p udp -m udp --dport 443 -j REJECT --reject-with icmp-port-unreachable", ChainQUIC, in, source)
	})
}

// writeDestinationReturns adds protected prefixes unless bypass already covers them.
func (p Plan) writeDestinationReturns(w restoreLine, chain string, bypass []netip.Prefix) {
	for _, d := range bypass {
		w("-A %s -d %s -j RETURN", chain, d)
	}
	for _, d := range p.ProtectedPrefixes {
		if slices.ContainsFunc(bypass, func(b netip.Prefix) bool {
			return b.Bits() <= d.Bits() && b.Contains(d.Addr())
		}) {
			continue
		}
		w("-A %s -d %s -j RETURN", chain, d)
	}
}

func (p Plan) writeSourceReturns(w restoreLine, chain string) {
	for _, e := range p.Excluded {
		w("-A %s -s %s -j RETURN", chain, host(e))
	}
	for _, e := range p.ExcludedIngress {
		w("-A %s -i %s -s %s -j RETURN", chain, e.Interface, host(e.IP))
	}
}

func (p Plan) writeProtocolBypass(w restoreLine, chain, protocol string) {
	for _, m := range p.InterceptionBypass {
		if m.Protocol != protocol {
			continue
		}
		in := ""
		if m.Interface != "" {
			in = " -i " + m.Interface
		}
		w("-A %s%s -s %s -d %s -j RETURN", chain, in, m.Source, m.Destination)
	}
}

// forEachRenderSource emits learned sources first, then global sources per ingress.
func (p Plan) forEachRenderSource(write func(iface, cidr string)) {
	for _, s := range p.SourcesIngress {
		write(s.Interface, host(s.IP))
	}
	for _, in := range p.Interfaces {
		for _, s := range p.Sources {
			write(in, s.String())
		}
	}
}

func host(a netip.Addr) string {
	return netip.PrefixFrom(a, a.BitLen()).String()
}

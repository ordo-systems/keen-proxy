package netfilter

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// nftChain describes the complete ordered program of a managed IPv4 hook.
type nftChain struct {
	name, kind, hook  string
	priority          int
	rules             []string
	neighborDependent bool
}

// NFTBatch renders an exclusive create of KeenProxy's IPv4 table. It cannot
// replace an existing table on its own: a caller may prepend a delete by
// handle only after checking ownership, then apply both in one transaction.
func (p Plan) NFTBatch() (string, error) {
	chains, err := p.nftChains()
	if err != nil {
		return "", err
	}
	var b strings.Builder
	// Older nft versions silently ignore chains nested in a create-table
	// command. Add them as explicit commands within the same transaction.
	fmt.Fprintf(&b, "create table ip %s { comment %q; }\n", nativeNFTTable, nativeNFTComment)
	for _, c := range chains {
		fmt.Fprintf(&b, "add chain ip %s %s { type %s hook %s priority %d; policy %s; }\n",
			nativeNFTTable, c.name, c.kind, c.hook, c.priority, nftHookPolicy)
		for _, rule := range c.rules {
			fmt.Fprintf(&b, "add rule ip %s %s %s\n", nativeNFTTable, c.name, rule)
		}
	}
	return b.String(), nil
}

const (
	nftHookPolicy = "accept"
	nftDNSProto   = "meta l4proto { tcp, udp }"
	nftReject     = "reject with icmp type port-unreachable"
)

// nftChains leaves firewall4 in charge of host policy and native NAT. DNS and
// TCP are ordered after fw4 dstnat (-100); UDP runs after destination NAT and
// before routing, so a native DNAT/hairpin flow never receives our TPROXY mark.
// The filter guards reject before fw4 filter (0) without overriding its policy.
func (p Plan) nftChains() ([]nftChain, error) {
	if err := p.validateNFTRender(); err != nil {
		return nil, err
	}
	dns := nftChain{name: "dns", kind: "nat", hook: "prerouting", priority: -99}
	dns.bypassConntrack()
	for _, in := range p.Interfaces {
		for _, source := range p.DNSBypassSources {
			dns.add("iifname %q ip saddr %s %s th dport 53 return", in, source, nftDNSProto)
		}
		// Plain DNS on a LAN interface is independent of application
		// participation and can target the router itself.
		dns.add("iifname %q %s th dport 53 redirect to :%d", in, nftDNSProto, p.DNSPort)
	}

	tcp := nftChain{name: "tcp_redirect", kind: "nat", hook: "prerouting", priority: -98}
	p.nftApplication(&tcp, "tcp", "tcp dport 53 return", "meta l4proto tcp redirect to :"+p.tcpRedirectPorts())
	chains := []nftChain{dns, tcp}
	if p.Mode == model.InterceptTProxy {
		udp := nftChain{name: "udp_tproxy", kind: "filter", hook: "prerouting", priority: -97}
		p.nftApplication(&udp, "udp", "udp dport { 53, 443 } return",
			fmt.Sprintf("meta l4proto udp tproxy to 127.0.0.1:%d meta mark set meta mark | %#x accept", p.UDPPort, p.FWMark))
		chains = append(chains, udp)
	}

	quic := nftChain{name: "quic_guard", kind: "filter", hook: "forward", priority: -5}
	p.nftApplication(&quic, "", "", "udp dport 443 "+nftReject)
	chains = append(chains, quic)
	if p.BlockEncryptedDNS {
		input := nftChain{name: "dns_guard_input", kind: "filter", hook: "input", priority: -5}
		forward := nftChain{name: "dns_guard_forward", kind: "filter", hook: "forward", priority: -6}
		for _, in := range p.Interfaces {
			// A concrete protocol keeps conntrack ports typed in older
			// versions of nft when the kernel rules are listed as JSON.
			for _, proto := range []string{"tcp", "udp"} {
				if p.DNSPort == 853 {
					// Only INPUT may admit a plaintext port 53 redirect to 853.
					input.add("iifname %q %s dport 853 ct direction original ct status dnat ct original proto-dst 53 return", in, proto)
				}
				// An earlier redirect or native DNAT may change the
				// visible port before INPUT or FORWARD; also match the tuple.
				rejects := []string{
					fmt.Sprintf("iifname %q %s dport 853 %s", in, proto, nftReject),
					fmt.Sprintf("iifname %q meta l4proto %s ct direction original ct original proto-dst 853 %s", in, proto, nftReject),
				}
				input.rules = append(input.rules, rejects...)
				forward.rules = append(forward.rules, rejects...)
			}
		}
		chains = append(chains, input, forward)
	}
	return chains, nil
}

// nftApplication puts exceptions before any ingress/source action. Only
// application REDIRECT/TPROXY use the general bypass list; forwarded QUIC has
// the same protected-prefix exceptions as the iptables plan.
func (p Plan) nftApplication(c *nftChain, protocol, portReturn, action string) {
	// Hook-only inspection ignores stale application rules even with no participants.
	c.neighborDependent = true
	if p.SourceCount() == 0 {
		return
	}
	c.bypassConntrack()
	p.nftAddressReturns(c, protocol != "")
	if portReturn != "" {
		c.rules = append(c.rules, portReturn)
		for _, m := range p.InterceptionBypass {
			if m.Protocol != protocol {
				continue
			}
			in := ""
			if m.Interface != "" {
				in = fmt.Sprintf("iifname %q ", m.Interface)
			}
			c.add("%sip saddr %s ip daddr %s return", in, m.Source, m.Destination)
		}
	}
	for _, s := range p.SourcesIngress {
		c.add("iifname %q ip saddr %s %s", s.Interface, s.IP, action)
	}
	for _, in := range p.Interfaces {
		for _, s := range p.Sources {
			c.add("iifname %q ip saddr %s %s", in, s.Masked(), action)
		}
	}
}

// nftAddressReturns exempts protected destinations and opted-out sources from
// all application chains; only REDIRECT and TPROXY get the general exemptions.
func (p Plan) nftAddressReturns(c *nftChain, includeGeneral bool) {
	if includeGeneral {
		// Use the kernel's local-address table instead of assuming one WAN IP.
		c.add("fib daddr type local return")
		for _, dst := range p.Bypass {
			c.add("ip daddr %s return", dst.Masked())
		}
	}
	for _, dst := range p.ProtectedPrefixes {
		c.add("ip daddr %s return", dst.Masked())
	}
	for _, e := range p.Excluded {
		c.add("ip saddr %s return", e)
	}
	for _, e := range p.ExcludedIngress {
		c.add("iifname %q ip saddr %s return", e.Interface, e.IP)
	}
}

func (c *nftChain) bypassConntrack() {
	// Match replies even when they are not DNATed (e.g. router-originated
	// connections), and both directions of any native DNAT including hairpin.
	c.rules = append(c.rules, "ct direction reply return", "ct status dnat return")
}

func (c *nftChain) add(format string, args ...any) {
	c.rules = append(c.rules, fmt.Sprintf(format, args...))
}

// validateNFTRender keeps plan data out of nft syntax and rejects features with
// lifecycle safety requirements that this backend cannot currently enforce.
func (p Plan) validateNFTRender() error {
	switch {
	case p.FakeIP:
		return fmt.Errorf("nftables does not support fake_ip")
	case p.OpenWrtScope != nil || p.ScopeGuardOnly:
		return fmt.Errorf("nftables does not support openwrt_scope")
	}
	if err := p.validateNFTModeAndPorts(); err != nil {
		return err
	}
	if !nftAllValid(nftBypassMatchValid, p.InterceptionBypass) {
		return fmt.Errorf("invalid nftables interception bypass")
	}
	for _, in := range p.Interfaces {
		if !nftLiteralInterface(in) {
			return fmt.Errorf("invalid nftables interface %q", in)
		}
	}
	return p.validateNFTAddresses()
}

func (p Plan) validateNFTModeAndPorts() error {
	switch {
	case p.Mode != model.InterceptRedirect && p.Mode != model.InterceptTProxy:
		return fmt.Errorf("invalid nftables interception mode")
	case len(p.Interfaces) != 0 && p.DNSPort == 0, p.SourceCount() != 0 && p.TCPPort == 0:
		return fmt.Errorf("missing nftables REDIRECT port")
	case p.Mode == model.InterceptTProxy && (p.UDPPort == 0 || p.FWMark == 0):
		return fmt.Errorf("missing nftables TPROXY port or mark")
	}
	return nil
}

func nftBypassMatchValid(m model.BypassMatch) bool {
	return (m.Interface == "" || nftLiteralInterface(m.Interface)) &&
		m.Source.Addr().Is4() && m.Destination.Addr().Is4()
}

func (p Plan) validateNFTAddresses() error {
	if !nftAllValid(func(s IngressSource) bool {
		return s.IP.Is4() && nftLiteralInterface(s.Interface)
	}, p.SourcesIngress, p.ExcludedIngress) {
		return fmt.Errorf("invalid nftables ingress source")
	}
	if !nftAllValid(netip.Addr.Is4, p.Excluded, p.DNSBypassSources) {
		return fmt.Errorf("invalid nftables IPv4 source address")
	}
	if !nftAllValid(func(prefix netip.Prefix) bool {
		return prefix.IsValid() && prefix.Addr().Is4()
	}, p.Sources, p.Bypass, p.ProtectedPrefixes) {
		return fmt.Errorf("invalid nftables IPv4 prefix")
	}
	return nil
}

// nftAllValid checks related lists without allocating a combined slice.
func nftAllValid[T any](valid func(T) bool, groups ...[]T) bool {
	for _, group := range groups {
		for _, value := range group {
			if !valid(value) {
				return false
			}
		}
	}
	return true
}

func nftLiteralInterface(in string) bool {
	// nft interprets a trailing '*' even inside quotes. Reject metacharacters
	// and all bytes that Go %q would have to escape; use only literal names.
	return len(in) > 0 && len(in) <= 15 && strings.IndexFunc(in, func(r rune) bool {
		return r < '!' || r > '~' || strings.ContainsRune(`*"\`, r)
	}) < 0
}

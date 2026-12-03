package compile

import (
	"errors"
	"fmt"
	"iter"
	"net/netip"
	"slices"

	"go4.org/netipx"

	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

const tagScopedTCPIn = "openwrt-scoped-tcp-in"

// ErrOpenWrtScopeTopology means the live IPv4 topology cannot safely host the scope.
var ErrOpenWrtScopeTopology = errors.New("unsafe openwrt_scope topology")

type compiledOpenWrtScope struct {
	plan    netfilter.OpenWrtScopePlan
	domains []string
	target  string
}

func compileOpenWrtScope(in Input) (*compiledOpenWrtScope, error) {
	s := in.Config.OpenWrtScope
	if s == nil {
		return nil, nil
	}
	g := in.Config.OpenWrtGroup()
	if g == nil {
		return nil, errors.New("openwrt_scope: missing scoped group")
	}
	if in.IngressInterfaces != nil && !slices.Contains(in.IngressInterfaces, s.Ingress) {
		return nil, fmt.Errorf("%w: ingress %q is not an eligible IPv4 client interface", ErrOpenWrtScopeTopology, s.Ingress)
	}

	var domains []string
	var destinations netipx.IPSetBuilder
	for raw := range g.ActiveEntries() {
		e, err := model.ParseEntry(raw)
		if err != nil {
			return nil, fmt.Errorf("openwrt_scope.group: %w", err)
		}
		if e.Kind == model.EntryDomain {
			domains = append(domains, e.Domain)
			continue
		}
		for _, protected := range in.ProtectedPrefixes {
			if e.Prefix.Overlaps(protected) {
				return nil, fmt.Errorf("%w: destination %s overlaps protected prefix %s", ErrOpenWrtScopeTopology, e.Prefix, protected)
			}
		}
		destinations.AddPrefix(e.Prefix)
	}
	set, err := destinations.IPSet()
	if err != nil {
		return nil, fmt.Errorf("openwrt_scope.group: %w", err)
	}
	listen, _ := netip.ParseAddrPort(s.DNSListen) // validated by model
	return &compiledOpenWrtScope{
		plan: netfilter.OpenWrtScopePlan{
			Ingress: s.Ingress, DNSListen: listen, TCPPort: s.TCPPort,
			ReplyMark: s.ReplyMark, Destinations: set.Prefixes(),
		},
		domains: domains, target: g.Target,
	}, nil
}

type scopeClientSources struct {
	split    []netip.Addr
	excluded []netip.Addr
}

func (s *scopeClientSources) add(ip netip.Addr, mode model.Mode) {
	if !ip.Is4() {
		return
	}
	switch mode {
	case model.ModeSplit:
		s.split = append(s.split, ip)
	case model.ModeOff, model.ModeFull:
		s.excluded = append(s.excluded, ip)
	}
}

func (s *scopeClientSources) exclusions(networks []policy) []netip.Prefix {
	var b netipx.IPSetBuilder
	// Apply the first matching network last, then resolve client overrides.
	for i := len(networks) - 1; i >= 0; i-- {
		p := networks[i]
		if !p.source.Addr().Is4() {
			continue
		}
		switch p.mode {
		case model.ModeSplit:
			b.RemovePrefix(p.source)
		case model.ModeOff, model.ModeFull:
			b.AddPrefix(p.source)
		}
	}
	for _, ip := range s.split {
		b.Remove(ip)
	}
	for _, ip := range s.excluded {
		b.Add(ip)
	}
	set, _ := b.IPSet() // all addresses and prefixes are valid IPv4
	prefixes := set.Prefixes()
	if len(prefixes) == 0 {
		return nil
	}
	return prefixes
}

// ordinaryGroups excludes the scoped group without changing the indices or
// DNS fallback tags of ordinary groups.
func ordinaryGroups(c *model.Config) iter.Seq2[int, *model.Group] {
	return func(yield func(int, *model.Group) bool) {
		for i := range c.Groups {
			g := &c.Groups[i]
			if g.Disabled || (c.OpenWrtScope != nil && g.Name == c.OpenWrtScope.Group) {
				continue
			}
			if !yield(i, g) {
				return
			}
		}
	}
}

func scopedTCPInbound(scope *netfilter.OpenWrtScopePlan) obj {
	return obj{
		"type": "tproxy", "tag": tagScopedTCPIn, "listen": "0.0.0.0",
		"listen_port": scope.TCPPort, "network": "tcp",
		"bind_interface": scope.Ingress, "routing_mark": scope.ReplyMark,
	}
}

func appendScopedTCPRules(rules []obj, scope *compiledOpenWrtScope, blocks []groupSet, outbound string) []obj {
	inbound := obj{"inbound": []string{tagScopedTCPIn}}
	// The ordinary private bypass precedes global blocks. Scoped flows must
	// instead honor all global blocks before any scoped route can accept them.
	for _, block := range blocks {
		rules = append(rules, obj{
			"type": "logical", "mode": "and", "rules": []obj{inbound, block.match()}, "action": "reject",
		})
	}

	// A default rule groups destination domain and IP conditions with OR.
	// Separate children require both the sniffed domain and original IP.
	return append(rules,
		obj{
			"type": "logical", "mode": "and",
			"rules":    []obj{inbound, {"domain_suffix": scope.domains}, {"ip_cidr": scope.plan.Destinations}},
			"outbound": outbound,
		},
		obj{"inbound": []string{tagScopedTCPIn}, "action": "reject"},
	)
}

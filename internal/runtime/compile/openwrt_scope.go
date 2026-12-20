package compile

import (
	"errors"
	"fmt"
	"iter"
	"net/netip"
	"slices"

	"go4.org/netipx"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
)

const tagScopedTCPIn = "openwrt-scoped-tcp-in"

// ErrOpenWrtScopeTopology means the live IPv4 topology cannot safely host the scope.
var ErrOpenWrtScopeTopology = errors.New("unsafe openwrt_scope topology")

// ScopeGuard controls whether an already accepted scope can admit traffic.
type ScopeGuard uint8

const (
	ScopeGuardNone    ScopeGuard = iota
	ScopeGuardKeepTCP            // fence traffic without restarting a core with a dormant inlet
	ScopeGuardDropTCP            // keep the ordinary core, without the scoped inlet
)

// OpenWrtScopeOverlap finds the first overlap with an on-link or local prefix.
func OpenWrtScopeOverlap(destinations, protected []netip.Prefix) (netip.Prefix, netip.Prefix) {
	for _, local := range protected {
		for _, dst := range destinations {
			if dst.Overlaps(local) {
				return dst, local
			}
		}
	}
	return netip.Prefix{}, netip.Prefix{}
}

type compiledOpenWrtScope struct {
	plan    netfilter.OpenWrtScopePlan
	domains []string
	target  string
	guard   ScopeGuard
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
	guard, err := initialOpenWrtScopeGuard(in, s.Ingress)
	if err != nil {
		return nil, err
	}
	domains, prefixes, err := openWrtScopeSelectors(g)
	if err != nil {
		return nil, fmt.Errorf("openwrt_scope.group: %w", err)
	}
	if dst, local := OpenWrtScopeOverlap(prefixes, in.ProtectedPrefixes); local.IsValid() {
		if in.AcceptedScope == nil {
			return nil, fmt.Errorf("%w: destination %s overlaps protected prefix %s", ErrOpenWrtScopeTopology, dst, local)
		}
		guard = ScopeGuardDropTCP
	}
	listen, _ := netip.ParseAddrPort(s.DNSListen) // validated by model
	return &compiledOpenWrtScope{
		plan: netfilter.OpenWrtScopePlan{
			Ingress: s.Ingress, DNSListen: listen, TCPPort: s.TCPPort,
			ReplyMark: s.ReplyMark, Destinations: prefixes,
		},
		domains: domains, target: g.Target,
		guard: guard,
	}, nil
}

// initialOpenWrtScopeGuard checks ingress eligibility before group compilation
// and defaults an accepted scope with an unavailable ingress to a TCP fence.
func initialOpenWrtScopeGuard(in Input, ingress string) (ScopeGuard, error) {
	unavailable := in.IngressInterfaces != nil && !slices.Contains(in.IngressInterfaces, ingress)
	if in.AcceptedScope == nil {
		if unavailable {
			return ScopeGuardNone, fmt.Errorf("%w: ingress %q is not an eligible IPv4 client interface", ErrOpenWrtScopeTopology, ingress)
		}
		if in.ScopeGuard != ScopeGuardNone {
			return ScopeGuardNone, fmt.Errorf("%w: cannot guard an unaccepted scope", ErrOpenWrtScopeTopology)
		}
	} else if unavailable && in.ScopeGuard == ScopeGuardNone {
		return ScopeGuardKeepTCP, nil
	}
	return in.ScopeGuard, nil
}

// openWrtScopeSelectors preserves active domain order and unions destination prefixes.
func openWrtScopeSelectors(g *model.Group) ([]string, []netip.Prefix, error) {
	var domains []string
	var destinations netipx.IPSetBuilder
	for raw := range g.ActiveEntries() {
		e, err := model.ParseEntry(raw)
		if err != nil {
			return nil, nil, err
		}
		if e.Kind == model.EntryDomain {
			domains = append(domains, e.Domain)
			continue
		}
		destinations.AddPrefix(e.Prefix)
	}
	set, err := destinations.IPSet()
	if err != nil {
		return nil, nil, err
	}
	return domains, set.Prefixes(), nil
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

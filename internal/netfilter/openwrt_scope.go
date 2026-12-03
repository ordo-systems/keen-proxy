package netfilter

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"

	"go4.org/netipx"
)

const scopeTable = "keenproxy_scope"

// HasOpenWrtScope reports whether a previous process left the owned table.
// An unavailable nft backend is indistinguishable from an absent table here.
func (f *Firewall) HasOpenWrtScope(ctx context.Context) bool {
	return f.Run.Run(ctx, "", "nft", "list", "table", "ip", scopeTable) == nil
}

// CheckOpenWrtScopePlatform checks that nft can read the system-owned fw4 table.
func (f *Firewall) CheckOpenWrtScopePlatform(ctx context.Context) error {
	if err := f.Run.Run(ctx, "", "nft", "list", "table", "inet", "fw4"); err != nil {
		return fmt.Errorf("openwrt_scope requires nftables and the OpenWrt fw4 table: %w", err)
	}
	return nil
}

// InstallOpenWrtScope atomically replaces just the dedicated scope table.
func (f *Firewall) InstallOpenWrtScope(ctx context.Context, p Plan) error {
	return f.replaceOpenWrtScope(ctx, p, false)
}

// GuardOpenWrtScope atomically disables interception while keeping eligible
// scope traffic from falling through to ordinary DNS or direct forwarding.
func (f *Firewall) GuardOpenWrtScope(ctx context.Context, p Plan) error {
	return f.replaceOpenWrtScope(ctx, p, true)
}

func (f *Firewall) replaceOpenWrtScope(ctx context.Context, p Plan, guardOnly bool) error {
	if p.OpenWrtScope == nil {
		return nil
	}
	chains, err := scopeChains(p, guardOnly)
	if err != nil {
		return err
	}
	var b strings.Builder
	b.WriteString(deleteScopeTable)
	fmt.Fprintf(&b, "table ip %s {\n", scopeTable)
	for _, c := range chains {
		fmt.Fprintf(&b, "  chain %s {\n    type %s hook %s priority %d; policy accept;\n", c.name, c.kind, c.hook, c.priority)
		for _, rule := range c.rules {
			fmt.Fprintf(&b, "    %s comment %q\n", rule, scopeRuleID(rule))
		}
		b.WriteString("  }\n")
	}
	b.WriteString("}\n")
	if err := f.Run.Run(ctx, b.String(), "nft", "-f", "-"); err != nil {
		return fmt.Errorf("replace OpenWrt scope firewall: %w", err)
	}
	return nil
}

// Nonexclusive add makes delete idempotent on nft versions without destroy;
// both commands must be in the same transaction, including during replace.
const deleteScopeTable = "add table ip " + scopeTable + "\ndelete table ip " + scopeTable + "\n"

// RemoveOpenWrtScope deletes only the owned scope table, if present.
func (f *Firewall) RemoveOpenWrtScope(ctx context.Context) error {
	if err := f.Run.Run(ctx, deleteScopeTable, "nft", "-f", "-"); err != nil {
		return fmt.Errorf("remove OpenWrt scope firewall: %w", err)
	}
	return nil
}

// VerifyOpenWrtScope checks the required base hooks and ordered rules of the scope table.
func (f *Firewall) VerifyOpenWrtScope(ctx context.Context, p Plan) error {
	if p.ScopeGuardOnly {
		return f.VerifyOpenWrtScopeGuard(ctx, p)
	}
	if p.OpenWrtScope != nil {
		if err := f.CheckOpenWrtScopePlatform(ctx); err != nil {
			return err
		}
	}
	return f.verifyOpenWrtScope(ctx, p, false)
}

// VerifyOpenWrtScopeGuard checks the independent fail-closed table without
// requiring fw4, which may be absent during a reload.
func (f *Firewall) VerifyOpenWrtScopeGuard(ctx context.Context, p Plan) error {
	return f.verifyOpenWrtScope(ctx, p, true)
}

func (f *Firewall) verifyOpenWrtScope(ctx context.Context, p Plan, guardOnly bool) error {
	if p.OpenWrtScope == nil {
		return nil
	}
	chains, err := scopeChains(p, guardOnly)
	if err != nil {
		return err
	}
	runner, ok := f.Run.(interface {
		Capture(context.Context, string, ...string) ([]byte, error)
	})
	if !ok {
		return fmt.Errorf("verify OpenWrt scope firewall: runner cannot capture nft output")
	}
	raw, err := runner.Capture(ctx, "nft", "-j", "list", "table", "ip", scopeTable)
	if err != nil {
		return fmt.Errorf("verify OpenWrt scope firewall: %w", err)
	}
	if err := verifyScopeTable(raw, chains); err != nil {
		return fmt.Errorf("verify OpenWrt scope firewall: %w", err)
	}
	return nil
}

type scopeChain struct {
	name, kind, hook string
	priority         int
	rules            []string
}

func scopeChains(p Plan, guardOnly bool) ([]scopeChain, error) {
	s := p.OpenWrtScope
	zone := uint16(s.ReplyMark)
	if len(s.Ingress) == 0 || len(s.Ingress) > 15 || s.Ingress == "lo" || strings.ContainsAny(s.Ingress, "*\\\"") ||
		!s.DNSListen.Addr().Is4() || !s.DNSListen.Addr().IsGlobalUnicast() || s.DNSListen.Port() == 0 || s.DNSListen.Port() == 53 ||
		s.TCPPort == 0 || s.TCPPort == 53 || s.TCPPort == s.DNSListen.Port() || zone == 0 || p.FWMark == 0 || s.ReplyMark&p.FWMark == p.FWMark {
		return nil, fmt.Errorf("invalid openwrt_scope firewall inputs")
	}
	var destinations, excluded netipx.IPSetBuilder
	for _, dst := range s.Destinations {
		if !dst.IsValid() || !dst.Addr().Is4() || !dst.Masked().Addr().IsPrivate() || dst.Bits() < 8 ||
			(dst.Addr().As4()[0] == 172 && dst.Bits() < 12) || (dst.Addr().As4()[0] == 192 && dst.Bits() < 16) {
			return nil, fmt.Errorf("openwrt_scope: destination %s is not a private IPv4 prefix", dst)
		}
		// A guard must keep fencing the scope after a topology conflict.
		if !guardOnly {
			for _, protected := range p.ProtectedPrefixes {
				if dst.Overlaps(protected) {
					return nil, fmt.Errorf("openwrt_scope: destination %s overlaps protected prefix %s", dst, protected)
				}
			}
		}
		destinations.AddPrefix(dst)
	}
	for _, source := range s.ExcludedSources {
		if !source.Addr().Is4() {
			return nil, fmt.Errorf("openwrt_scope: invalid excluded IPv4 source %s", source)
		}
		excluded.AddPrefix(source)
	}
	destinationSet, err := destinations.IPSet()
	if err != nil || len(destinationSet.Ranges()) == 0 {
		return nil, fmt.Errorf("openwrt_scope: no valid private IPv4 destinations")
	}
	excludedSet, err := excluded.IPSet()
	if err != nil {
		return nil, fmt.Errorf("openwrt_scope: invalid excluded sources: %w", err)
	}

	in := fmt.Sprintf("iifname %q", s.Ingress)
	zoneSet := fmt.Sprintf(" ct zone set %d", zone)
	zoneMatch := fmt.Sprintf(" ct zone %d", zone)
	dstSet := scopeLiteralSet(destinationSet.Prefixes())
	dnsSource := ""
	if len(p.DNSBypassSources) != 0 {
		dnsSource = " ip saddr != " + scopeLiteralSet(p.DNSBypassSources)
	}
	appSource := ""
	if ranges := excludedSet.Prefixes(); len(ranges) != 0 {
		appSource = " ip saddr != " + scopeLiteralSet(ranges)
	}
	const dnsProto = "meta l4proto { tcp, udp }"
	dns := in + dnsSource + " " + dnsProto + " th dport 53"
	app := in + appSource + " ip daddr " + dstSet + " tcp dport != 53 fib daddr type unicast"
	dnsListener := fmt.Sprintf("ip daddr %s %s th dport %d", s.DNSListen.Addr(), dnsProto, s.DNSListen.Port())
	tcpListener := fmt.Sprintf("%s fib daddr type local tcp dport %d drop", in, s.TCPPort)
	if guardOnly {
		return []scopeChain{
			{"ingress", "filter", "prerouting", -300, []string{dns + " drop", app + " drop"}},
			{"input", "filter", "input", -5, []string{dnsListener + " drop", tcpListener}},
		}, nil
	}
	marked := fmt.Sprintf("meta mark %#x", s.ReplyMark)
	dnsReply := fmt.Sprintf("%s ip saddr %s %s th sport %d", marked, s.DNSListen.Addr(), dnsProto, s.DNSListen.Port())
	appReply := marked + " ip saddr " + dstSet + " tcp sport != 53"
	dnsOriginal := " " + dnsProto + " ct original proto-dst 53"
	original := zoneMatch + " ct direction original"

	return []scopeChain{
		{"ingress", "filter", "prerouting", -300, []string{dns + zoneSet, app + zoneSet}},
		{"output", "filter", "output", -300, []string{dnsReply + zoneSet, appReply + zoneSet}},
		{"proxy_tcp", "filter", "prerouting", -150, []string{
			fmt.Sprintf("%s%s tproxy to 127.0.0.1:%d meta mark set meta mark | %#x accept", app, original, s.TCPPort, p.FWMark),
		}},
		{"dns", "nat", "prerouting", -105, []string{dns + zoneMatch + " dnat to " + s.DNSListen.String()}},
		{"input", "filter", "input", -5, []string{
			in + dnsSource + original + " ct status dnat " + dnsListener + " ct original proto-dst 53 return",
			// Old conntrack NAT bindings may survive a change of DNS listener.
			in + dnsSource + original + dnsOriginal + " drop",
			dnsListener + " drop",
			tcpListener,
		}},
		{"forward", "filter", "forward", -5, []string{
			in + dnsSource + original + dnsOriginal + " drop",
			// Use the original tuple so other destination NAT cannot make a
			// failed interception escape through ordinary routing.
			in + appSource + original + " meta l4proto tcp ct original ip daddr " + dstSet + " ct original proto-dst != 53 drop",
		}},
	}, nil
}

func scopeLiteralSet[T fmt.Stringer](values []T) string {
	var b strings.Builder
	b.WriteString("{ ")
	for i, v := range values {
		if i != 0 {
			b.WriteString(", ")
		}
		b.WriteString(v.String())
	}
	b.WriteString(" }")
	return b.String()
}

// A rule comment ties the observed rule and its position to the desired plan
// without depending on nft versions' normalizations of equivalent expressions.
func scopeRuleID(rule string) string {
	return fmt.Sprintf("keenproxy:%x", sha256.Sum256([]byte(rule)))
}

func verifyScopeTable(raw []byte, want []scopeChain) error {
	type nftObject struct {
		Family, Table, Name, Chain, Hook, Type, Policy, Comment string
		Prio                                                    int
		Expr                                                    []json.RawMessage
	}
	var dump struct {
		NFTables []struct{ Table, Chain, Rule *nftObject }
	}
	if err := json.Unmarshal(raw, &dump); err != nil {
		return fmt.Errorf("decode nft table: %w", err)
	}
	validTable := func(o *nftObject) bool { return o.Family == "ip" && o.Table == scopeTable }
	var table bool
	chains := make(map[string]*nftObject, len(want))
	rules := make(map[string][]string, len(want))
	for _, o := range dump.NFTables {
		switch {
		case o.Table != nil && o.Table.Family == "ip" && o.Table.Name == scopeTable:
			table = true
		case o.Chain != nil && validTable(o.Chain):
			chains[o.Chain.Name] = o.Chain
		case o.Rule != nil && validTable(o.Rule) && len(o.Rule.Expr) != 0:
			rules[o.Rule.Chain] = append(rules[o.Rule.Chain], o.Rule.Comment)
		}
	}
	if !table || len(chains) != len(want) || len(rules) != len(want) {
		return fmt.Errorf("nft table ip %s is missing or incomplete", scopeTable)
	}
	for _, c := range want {
		if got := chains[c.name]; got == nil || got.Type != c.kind || got.Hook != c.hook || got.Prio != c.priority || got.Policy != "accept" {
			return fmt.Errorf("nft chain %s is missing or has the wrong hook", c.name)
		}
		got := rules[c.name]
		if len(got) != len(c.rules) {
			return fmt.Errorf("nft chain %s is missing required rules", c.name)
		}
		for i, rule := range c.rules {
			if got[i] != scopeRuleID(rule) {
				return fmt.Errorf("nft chain %s has a stale or unexpected rule at position %d", c.name, i+1)
			}
		}
	}
	return nil
}

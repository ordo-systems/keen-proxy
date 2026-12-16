package netfilter

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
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

// scopeChains plans the ordered scope table for both installation and verification.
func scopeChains(p Plan, guardOnly bool) ([]scopeChain, error) {
	s := p.OpenWrtScope
	zone := uint16(s.ReplyMark)
	// A zero firewall mark also fails the containment check.
	if !validScopeIngress(s.Ingress) || !validScopeListeners(s) || zone == 0 || s.ReplyMark&p.FWMark == p.FWMark {
		return nil, fmt.Errorf("invalid openwrt_scope firewall inputs")
	}
	// A guard must keep fencing the scope after a topology conflict.
	protected := p.ProtectedPrefixes
	if guardOnly {
		protected = nil
	}
	destinations, excluded, err := scopePrefixSets(s, protected)
	if err != nil {
		return nil, err
	}

	in := fmt.Sprintf("iifname %q", s.Ingress)
	dstSet := scopeLiteralSet(destinations)
	dnsIngress := in + scopeSourceBypass(p.DNSBypassSources)
	appIngress := in + scopeSourceBypass(excluded)
	const dnsProto = "meta l4proto { tcp, udp }"
	dns := dnsIngress + " " + dnsProto + " th dport 53"
	app := appIngress + " ip daddr " + dstSet + " tcp dport != 53 fib daddr type unicast"
	dnsListener := fmt.Sprintf("ip daddr %s %s th dport %d", s.DNSListen.Addr(), dnsProto, s.DNSListen.Port())
	dnsListenerDrop := dnsListener + " drop"
	tcpListenerDrop := fmt.Sprintf("%s fib daddr type local tcp dport %d drop", in, s.TCPPort)
	if guardOnly {
		return []scopeChain{
			{"ingress", "filter", "prerouting", -300, []string{dns + " drop", app + " drop"}},
			{"input", "filter", "input", -5, []string{dnsListenerDrop, tcpListenerDrop}},
		}, nil
	}

	zoneSet := fmt.Sprintf(" ct zone set %d", zone)
	zoneMatch := fmt.Sprintf(" ct zone %d", zone)
	original := zoneMatch + " ct direction original"
	marked := fmt.Sprintf("meta mark %#x", s.ReplyMark)
	dnsReply := fmt.Sprintf("%s ip saddr %s %s th sport %d", marked, s.DNSListen.Addr(), dnsProto, s.DNSListen.Port())
	appReply := marked + " ip saddr " + dstSet + " tcp sport != 53"
	dnsOriginal := dnsIngress + original
	// Old conntrack NAT bindings may survive a change of DNS listener.
	dnsOriginalDrop := dnsOriginal + " " + dnsProto + " ct original proto-dst 53 drop"

	return []scopeChain{
		{"ingress", "filter", "prerouting", -300, []string{dns + zoneSet, app + zoneSet}},
		{"output", "filter", "output", -300, []string{dnsReply + zoneSet, appReply + zoneSet}},
		{"proxy_tcp", "filter", "prerouting", -150, []string{
			fmt.Sprintf("%s%s tproxy to 127.0.0.1:%d meta mark set meta mark | %#x accept", app, original, s.TCPPort, p.FWMark),
		}},
		{"dns", "nat", "prerouting", -105, []string{dns + zoneMatch + " dnat to " + s.DNSListen.String()}},
		{"input", "filter", "input", -5, []string{
			dnsOriginal + " ct status dnat " + dnsListener + " ct original proto-dst 53 return",
			dnsOriginalDrop,
			dnsListenerDrop,
			tcpListenerDrop,
		}},
		{"forward", "filter", "forward", -5, []string{
			dnsOriginalDrop,
			// Use the original tuple so other destination NAT cannot make a
			// failed interception escape through ordinary routing.
			appIngress + original + " meta l4proto tcp ct original ip daddr " + dstSet + " ct original proto-dst != 53 drop",
		}},
	}, nil
}

func validScopeIngress(ingress string) bool {
	return ingress != "" && len(ingress) <= 15 && ingress != "lo" && !strings.ContainsAny(ingress, "*\\\"")
}

func validScopeListeners(s *OpenWrtScopePlan) bool {
	dnsAddr, dnsPort := s.DNSListen.Addr(), s.DNSListen.Port()
	return dnsAddr.Is4() && dnsAddr.IsGlobalUnicast() && validScopeListenerPort(dnsPort) &&
		validScopeListenerPort(s.TCPPort) && s.TCPPort != dnsPort
}

func validScopeListenerPort(port uint16) bool {
	return port != 0 && port != 53
}

// scopePrefixSets normalizes both sets while keeping validation in input order.
func scopePrefixSets(s *OpenWrtScopePlan, protected []netip.Prefix) ([]netip.Prefix, []netip.Prefix, error) {
	var destinations, excluded netipx.IPSetBuilder
	for _, dst := range s.Destinations {
		r := netipx.RangeOfPrefix(dst)
		if !privateScopeRange(r) {
			return nil, nil, fmt.Errorf("openwrt_scope: destination %s is not a private IPv4 prefix", dst)
		}
		for _, prefix := range protected {
			if dst.Overlaps(prefix) {
				return nil, nil, fmt.Errorf("openwrt_scope: destination %s overlaps protected prefix %s", dst, prefix)
			}
		}
		destinations.AddRange(r)
	}
	for _, source := range s.ExcludedSources {
		if !source.Addr().Is4() {
			return nil, nil, fmt.Errorf("openwrt_scope: invalid excluded IPv4 source %s", source)
		}
		excluded.AddPrefix(source)
	}
	if len(s.Destinations) == 0 {
		return nil, nil, fmt.Errorf("openwrt_scope: no valid private IPv4 destinations")
	}
	destinationSet, _ := destinations.IPSet() // Only validated ranges were added.
	excludedSet, err := excluded.IPSet()
	if err != nil {
		return nil, nil, fmt.Errorf("openwrt_scope: invalid excluded sources: %w", err)
	}
	return destinationSet.Prefixes(), excludedSet.Prefixes(), nil
}

// An IPv4 CIDR with two private endpoints fits entirely inside one RFC 1918 block.
func privateScopeRange(r netipx.IPRange) bool {
	first := r.From()
	return first.Is4() && first.IsPrivate() && r.To().IsPrivate()
}

func scopeSourceBypass[T fmt.Stringer](values []T) string {
	if len(values) == 0 {
		return ""
	}
	return " ip saddr != " + scopeLiteralSet(values)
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

// nftObject holds the fields read from tables, chains, and rules in nft's JSON dump.
type nftObject struct {
	Family, Table, Name, Chain, Hook, Type, Policy, Comment string
	Prio                                                    int
	Expr                                                    []json.RawMessage
}

type scopeNFTEntry = struct{ Table, Chain, Rule *nftObject }

func (o *nftObject) inScopeTable() bool {
	return o != nil && o.Family == "ip" && o.Table == scopeTable
}

// verifyScopeTable checks inventory before reporting the first mismatch in plan order.
func verifyScopeTable(raw []byte, want []scopeChain) error {
	var dump struct {
		NFTables []scopeNFTEntry
	}
	if err := json.Unmarshal(raw, &dump); err != nil {
		return fmt.Errorf("decode nft table: %w", err)
	}

	table, chains, rules := scopeTableInventory(dump.NFTables, len(want))
	if !table || len(chains) != len(want) || len(rules) != len(want) {
		return fmt.Errorf("nft table ip %s is missing or incomplete", scopeTable)
	}
	for _, c := range want {
		if err := verifyScopeChain(c, chains[c.name], rules[c.name]); err != nil {
			return err
		}
	}
	return nil
}

// scopeTableInventory filters the scope table and retains the dump's rule order per chain.
func scopeTableInventory(entries []scopeNFTEntry, wantCount int) (bool, map[string]*nftObject, map[string][]string) {
	var table bool
	chains := make(map[string]*nftObject, wantCount)
	rules := make(map[string][]string, wantCount)
	for _, o := range entries {
		switch {
		case o.Table != nil && o.Table.Family == "ip" && o.Table.Name == scopeTable:
			table = true
		case o.Chain.inScopeTable():
			chains[o.Chain.Name] = o.Chain
		case o.Rule.inScopeTable() && len(o.Rule.Expr) != 0:
			rules[o.Rule.Chain] = append(rules[o.Rule.Chain], o.Rule.Comment)
		}
	}
	return table, chains, rules
}

func verifyScopeChain(want scopeChain, chain *nftObject, ruleIDs []string) error {
	if chain == nil || chain.Type != want.kind || chain.Hook != want.hook || chain.Prio != want.priority || chain.Policy != "accept" {
		return fmt.Errorf("nft chain %s is missing or has the wrong hook", want.name)
	}
	if len(ruleIDs) != len(want.rules) {
		return fmt.Errorf("nft chain %s is missing required rules", want.name)
	}
	for i, rule := range want.rules {
		if ruleIDs[i] != scopeRuleID(rule) {
			return fmt.Errorf("nft chain %s has a stale or unexpected rule at position %d", want.name, i+1)
		}
	}
	return nil
}

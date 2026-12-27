// Package compile deterministically converts configuration into sing-box JSON
// and a firewall plan without runtime side effects.
package compile

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/domain/fakeip"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/domain/ruletags"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
)

const (
	tagTCPIn  = "tcp-in"
	tagUDPIn  = "udp-in"
	tagDirect = "direct"
)

// ErrIngressRuleBudget means resolved addresses make a plan too large to install.
var ErrIngressRuleBudget = errors.New("exceeds the multi-interface firewall rule budget")

// IngressRuleBudgetMembership describes policy membership from a rejected
// bound-client plan. Its compiler Output remains empty and must not be applied.
type IngressRuleBudgetMembership struct {
	err     error
	Members map[string][]string
}

func (e *IngressRuleBudgetMembership) Error() string { return e.err.Error() }
func (e *IngressRuleBudgetMembership) Unwrap() error { return e.err }

// ErrFakeIPPoolConflict means a real destination must not be used by the synthetic pool.
var ErrFakeIPPoolConflict = model.ErrFakeIPPoolConflict

// Input combines validated configuration with runtime address information.
type Input struct {
	Config *model.Config
	// ProtectedPrefixes is the runtime snapshot of on-link and local IPv4 destinations.
	ProtectedPrefixes []netip.Prefix
	// IngressInterfaces narrows interface-scoped rules to runtime-eligible
	// interfaces. Nil means compile-only preflight; an empty slice means the
	// live topology has no eligible ingress interfaces.
	IngressInterfaces []string
	// AcceptedScope allows a previously installed scope to stay guarded.
	// Keep its source exceptions without a fresh ARP view.
	AcceptedScope *netfilter.OpenWrtScopePlan
	// ScopeGuard can also hold the accepted scope after a listener bind failure.
	ScopeGuard ScopeGuard
	// Neighbors is the ARP snapshot for clients without static IPs.
	Neighbors devices.Neighbors
	// NDMSMembers is the runtime-only overlay: known MACs mapped to participating
	// profile IDs, or the empty string for Off. An explicit client mode or target
	// takes precedence; identity rows (name and/or pinned address) follow the overlay.
	NDMSMembers map[string]string
	// RuleSetDir holds local rule-set files referenced by the generated configuration.
	RuleSetDir string
	// DNSRuleSetDir holds ephemeral DNS fallback rule-sets (dns-*.json).
	// Empty defaults to RuleSetDir.
	DNSRuleSetDir string
	// NativeRuleSetDir holds durable binary input assets, not derived files.
	NativeRuleSetDir string
}

// Output contains the engine configuration and runtime artifacts to apply.
type Output struct {
	// SingBox carries the client snapshot only with InlineClientRules.
	SingBox []byte
	// RuleSets maps filenames to local rule-set contents. sing-box watches these
	// files for changes, including ordinary (unbound) client class addresses.
	RuleSets map[string][]byte
	// InlineClientRules switches client membership atomically with the engine
	// generation instead of publishing watched client address files.
	InlineClientRules bool
	// DirectSourceTags identifies generated Direct leaves and their socket bindings.
	DirectSourceTags map[string]model.DirectSource
	// DirectSelectorHeads maps each bound failover selector to its logical head.
	DirectSelectorHeads map[string]string
	// DirectClassBases maps each bound client class to its original routing class.
	DirectClassBases map[string]string
	// BoundClientMembers lists sorted source prefixes per binding-sensitive class.
	// This includes system overrides of bound networks, but not rejected conflicts.
	BoundClientMembers map[string][]string
	// Countries lists ISO codes whose geoip-<code>.json files the daemon must
	// populate with country prefixes in RuleSetDir.
	Countries []string
	// Categories lists labels whose geocat-<label>.json files the daemon must
	// populate from category databases.
	Categories []string
	// ServerHosts maps connection IDs to server addresses or hostnames.
	ServerHosts map[string]string
	// Failover describes chains the daemon probes and switches through selectors.
	Failover []FailoverChain
	// Subscriptions describes subscription selectors the daemon manages.
	Subscriptions []SubscriptionChain
	// BlockedRouterTransports indicates that runtime block outbounds replaced
	// profiles whose actual transports must be checked before saving.
	BlockedRouterTransports bool
	Plan                    netfilter.Plan
}

// Ordinary client classes depend only on configuration. Inline bound variants
// also depend on the accepted address and membership snapshot.
const (
	classOff            = ruletags.ClientOffTag
	classSplit          = ruletags.ClientSplitTag
	classFull           = ruletags.ClientFullTagPrefix    // logical tag + target ID
	classFullFilePrefix = "clients-target-"               // filename + digest of target ID
	classProfile        = ruletags.ClientProfileTagPrefix // + configured profile ordinal
)

// FullClientRuleSetFilename maps a logical connection or subscription ID to a
// child filename in a namespace distinct from old tag-derived filenames.
func FullClientRuleSetFilename(id string) string {
	sum := sha256.Sum256([]byte(id))
	return classFullFilePrefix + hex.EncodeToString(sum[:]) + ".json"
}

// IsPrunableClientRuleSetFilename identifies generated client sets that can
// stop being referenced, without claiming every similarly named file.
func IsPrunableClientRuleSetFilename(name string) bool {
	if isDigestRuleSetFilename(name, classFullFilePrefix, sha256.Size) {
		return true
	}
	stem, ok := strings.CutSuffix(name, ".json")
	if !ok {
		return false
	}
	ordinal, ok := strings.CutPrefix(stem, classProfile)
	if !ok {
		return false
	}
	index, err := strconv.Atoi(ordinal)
	return err == nil && index >= 0 && strconv.Itoa(index) == ordinal
}

// LegacyFullClientRuleSetID recognizes direct child names from the old layout.
// The name alone cannot establish that an old file belongs to this daemon.
func LegacyFullClientRuleSetID(name string) (string, bool) {
	stem, ok := strings.CutSuffix(name, ".json")
	if !ok {
		return "", false
	}
	id, ok := strings.CutPrefix(stem, classFull)
	return id, ok && id != "" && !strings.ContainsAny(id, "/\\\x00")
}

func isDigestRuleSetFilename(name, prefix string, size int) bool {
	stem, ok := strings.CutPrefix(name, prefix)
	if !ok {
		return false
	}
	digest, ok := strings.CutSuffix(stem, ".json")
	if !ok || len(digest) != 2*size {
		return false
	}
	for i := range len(digest) {
		if c := digest[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// noSource keeps empty classes from matching every source.
const noSource = "255.255.255.255/32"

// policy assigns routing behavior to one client or network prefix.
type policy struct {
	source       netip.Prefix
	mode         model.Mode
	target       string
	class        string // optional NDMS split class
	directSource model.DirectSource
	// One-based index of the inherited network when an override clears its binding.
	systemOverrideNetwork int
}

// excludedPolicy is a deferred Off policy; a pinned address is global rather
// than tied to the client's observed ingress.
type excludedPolicy struct {
	policy
	pinned bool
}

// Compile builds runtime artifacts from a configuration that has passed Validate.
// A rejected configuration returns no installable artifacts.
func Compile(in Input) (Output, error) {
	c := in.Config
	scope, err := compileOpenWrtScope(in)
	if err != nil {
		return Output{}, err
	}
	conns, err := connections(c)
	if err != nil {
		return Output{}, err
	}
	fakeIPNames := c.FakeIPNames()
	plan, err := compileFirewallPlan(in, scope, conns.servers, len(fakeIPNames) != 0)
	if err != nil {
		return Output{}, err
	}

	classes, splitClasses := clientClasses(c)
	clients, networks := policies(in, &plan, splitClasses)
	if plan.ScopeGuardOnly {
		// Keep accepted exceptions even when the scoped engine inlet goes away.
		scope.plan.ExcludedSources = in.AcceptedScope.ExcludedSources
		if scope.guard == ScopeGuardDropTCP {
			scope = nil
		}
	}
	inline := inlineClientRules(c)
	budgetErr := checkIngressRuleBudget(c, &plan)
	if budgetErr != nil && !inline {
		return Output{}, budgetErr
	}

	chains, tags := failover(c)
	subChains := subscriptions(c, tags)
	direct := newDirectRouting(c, chains, tags)
	classes, classBases, err := direct.populateClientClasses(classes, clients, inline)
	if err != nil {
		return Output{}, err
	}
	var conflictingClients []string
	var members map[string][]string
	if inline {
		conflictingClients = conflictingClientSources(clients)
		members = direct.boundClientMembers(classes, clients, networks, conflictingClients)
	}
	if budgetErr != nil {
		// Return membership for quarantine, but never an installable plan.
		return Output{}, &IngressRuleBudgetMembership{err: budgetErr, Members: members}
	}

	dnsRuleSetDir := in.DNSRuleSetDir
	if dnsRuleSetDir == "" {
		dnsRuleSetDir = in.RuleSetDir
	}
	engineConfig, geo := singBox(c, in.RuleSetDir, dnsRuleSetDir, in.NativeRuleSetDir, networks, classes, conflictingClients, conns, chains, subChains, direct, scope, fakeIPNames, inline)
	sb, err := json.MarshalIndent(engineConfig, "", "  ")
	if err != nil {
		return Output{}, err
	}
	sets, err := compileRuleSets(c, classes, inline)
	if err != nil {
		return Output{}, err
	}
	sourceTags, selectorHeads := direct.metadata()
	return Output{
		SingBox:                 sb,
		RuleSets:                sets,
		InlineClientRules:       inline,
		DirectSourceTags:        sourceTags,
		DirectSelectorHeads:     selectorHeads,
		DirectClassBases:        classBases,
		BoundClientMembers:      members,
		Countries:               geo.countries,
		Categories:              geo.categories,
		ServerHosts:             conns.hosts,
		Failover:                chains,
		Subscriptions:           subChains,
		BlockedRouterTransports: conns.blockedRouterTransports,
		Plan:                    plan,
	}, nil
}

// compileFirewallPlan checks destination exemptions before resolving source policy.
func compileFirewallPlan(in Input, scope *compiledOpenWrtScope, servers []netip.Addr, fakeIPActive bool) (netfilter.Plan, error) {
	c := in.Config
	bypass := netfilter.DefaultBypass()
	for _, addr := range servers {
		bypass = append(bypass, netip.PrefixFrom(addr, 32))
	}
	matches, err := c.BypassMatches(fakeIPActive)
	if err != nil {
		return netfilter.Plan{}, fmt.Errorf("interception_bypass: %w", err)
	}
	if fakeIPActive {
		for _, prefixes := range [][]netip.Prefix{bypass, in.ProtectedPrefixes} {
			for _, prefix := range prefixes {
				if prefix.Overlaps(fakeip.Prefix) {
					return netfilter.Plan{}, fmt.Errorf("fake_ip: %w (%s and %s)", ErrFakeIPPoolConflict, fakeip.Prefix, prefix)
				}
			}
		}
	}
	interfaces := in.IngressInterfaces
	if interfaces == nil {
		interfaces = c.LAN.IngressInterfaces()
	}
	plan := netfilter.Plan{
		Backend:            c.Firewall.EffectiveBackend(),
		FakeIP:             fakeIPActive,
		BlockEncryptedDNS:  c.DNS.BlockEncrypted,
		DNSBypassSources:   dnsBypassAddresses(c.DNS.BypassSources),
		Mode:               c.Intercept.Mode,
		Interfaces:         interfaces,
		DNSPort:            mustPort(c.DNS.Listen),
		TCPPort:            c.Intercept.TCPPort,
		UDPPort:            c.Intercept.UDPPort,
		FWMark:             c.Intercept.FWMark,
		Bypass:             bypass,
		ProtectedPrefixes:  in.ProtectedPrefixes,
		InterceptionBypass: matches,
	}
	if scope != nil {
		plan.OpenWrtScope = &scope.plan
		plan.ScopeGuardOnly = scope.guard != ScopeGuardNone
	}
	return plan, nil
}

// dnsBypassAddresses keeps the first occurrence of each validated source.
func dnsBypassAddresses(sources []string) []netip.Addr {
	if len(sources) == 0 {
		return nil
	}
	addrs := make([]netip.Addr, 0, len(sources))
	seen := make(map[netip.Addr]struct{}, len(sources))
	for _, source := range sources {
		addr, _ := netip.ParseAddr(source) // validated by model
		if _, exists := seen[addr]; exists {
			continue
		}
		seen[addr] = struct{}{}
		addrs = append(addrs, addr)
	}
	return addrs
}

// compileRuleSets always publishes the DNS sets, but only unbound clients
// get watched files; inline clients change together with the engine.
func compileRuleSets(c *model.Config, classes []clientSourceClass, inline bool) (map[string][]byte, error) {
	sets := DNSRuleSets(c, nil)
	if inline {
		return sets, nil
	}
	local, err := clientRuleSets(classes)
	if err != nil {
		return nil, err
	}
	for name, raw := range local {
		sets[name] = raw
	}
	return sets, nil
}

// checkIngressRuleBudget rejects a resolved multi-interface or scoped plan that exceeds
// the configuration-time firewall budget. Address resolution can add one
// exclusion per observed address/interface pair, so the preliminary estimate
// alone cannot bound the installed rule set; never truncate those exclusions.
func checkIngressRuleBudget(c *model.Config, plan *netfilter.Plan) error {
	if len(c.LAN.AdditionalInterfaces) == 0 && plan.OpenWrtScope == nil {
		return nil
	}
	if n := plan.InterfaceRuleCount(); n > model.MaxFirewallRules {
		if plan.OpenWrtScope != nil {
			return fmt.Errorf("openwrt_scope: resolved firewall plan expands to %d interface-scoped rules, limit %d: %w; reduce scoped prefixes or source policies", n, model.MaxFirewallRules, ErrIngressRuleBudget)
		}
		return fmt.Errorf("lan.additional_interfaces: resolved firewall plan expands to %d interface-scoped rules, limit %d: %w; reduce interfaces, client addresses, source policies or DNS bypass addresses", n, model.MaxFirewallRules, ErrIngressRuleBudget)
	}
	return nil
}

// obj is a JSON-shaped engine configuration node.
type obj = map[string]any

// FailoverChain describes a sing-box selector and its ordered fallback members.
type FailoverChain struct {
	ID          string                // connection referenced by groups and clients
	Tag         string                // shared selector tag
	Chain       []string              // enabled IDs in priority order; may end in direct, or contain only block
	BoundDirect []BoundDirectSelector // policy selectors with the same failover state
}

// FailoverTagPrefix is the model-owned fallback selector prefix.
const FailoverTagPrefix = model.FailoverTagPrefix

// failover maps route targets to selectors while preserving connection IDs on
// actual outbounds so statistics and journals identify the selected connection.
func failover(c *model.Config) ([]FailoverChain, map[string]string) {
	var chains []FailoverChain
	tags := map[string]string{}
	for i := range c.Connections {
		cn := &c.Connections[i]
		tag := c.FailoverSelectorTag(cn)
		if tag == "" {
			continue
		}
		fc := FailoverChain{ID: cn.ID, Tag: tag, Chain: c.ActiveChain(cn.ID)}
		chains = append(chains, fc)
		tags[cn.ID] = fc.Tag
	}
	return chains, tags
}

// SubscriptionChain describes a subscription selector and its member exits.
// Unlike fallback chains, subscription switches keep existing connections so
// long-lived sessions survive a server change. The compiled default is always
// the first member; the daemon applies manual selection at runtime so changing
// it never restarts the engine.
type SubscriptionChain struct {
	ID          string   // subscription ID referenced by groups and clients
	Tag         string   // selector tag
	Mode        string   // auto (best latency) or manual
	Selected    string   // manual member selection
	ManualOrder []string // primary and enabled backups, independent of engine order
	Members     []string // enabled member IDs; block when the subscription has no exit
}

// DefaultMember is the member a subscription starts with before probing.
func (sc SubscriptionChain) DefaultMember() string {
	if sc.Mode == model.SubscriptionManual {
		if slices.Contains(sc.Members, sc.Selected) {
			return sc.Selected
		}
		return model.TargetBlock
	}
	if len(sc.Members) == 0 {
		return model.TargetBlock
	}
	return sc.Members[0]
}

// SubscriptionTagPrefix is the model-owned subscription selector prefix.
const SubscriptionTagPrefix = model.SubscriptionTagPrefix

// subscriptions maps subscription targets to selectors over their enabled
// members. A disabled or empty subscription blocks instead of leaking direct.
func subscriptions(c *model.Config, tags map[string]string) []SubscriptionChain {
	var chains []SubscriptionChain
	for _, s := range c.Subscriptions {
		sc := SubscriptionChain{ID: s.ID, Tag: model.SubscriptionTagPrefix + s.ID, Mode: s.Mode, Selected: s.Selected}
		if !s.Disabled && !s.SelectionRequired {
			sc.Members = c.ActiveSubscriptionMembers(s.ID)
			if s.Mode == model.SubscriptionManual && !slices.Contains(sc.Members, s.Selected) {
				// A missing or disabled manual selection must never use another exit.
				sc.Members = nil
			} else if len(s.ManualBackups) > 0 {
				sc.ManualOrder = manualSubscriptionOrder(s.Selected, s.ManualBackups, sc.Members)
			}
		}
		if len(sc.Members) == 0 {
			sc.Members = []string{model.TargetBlock}
		}
		chains = append(chains, sc)
		tags[s.ID] = sc.Tag
	}
	return chains
}

// manualSubscriptionOrder preserves backup priority without changing engine
// order. If all configured backups are disabled, the primary remains alone.
func manualSubscriptionOrder(selected string, backups, members []string) []string {
	enabled := make(map[string]bool, len(members))
	for _, id := range members {
		enabled[id] = true
	}
	order := []string{selected}
	for _, id := range backups {
		if enabled[id] {
			order = append(order, id)
		}
	}
	return order
}

// singBox orders global blocks, client policies, and network policies after sniffing.
func singBox(c *model.Config, ruleSetDir, dnsRuleSetDir, nativeRuleSetDir string, networks []policy, classes []clientSourceClass, conflictingClients []string, conns connOut, chains []FailoverChain, subChains []SubscriptionChain, direct *directRouting, scope *compiledOpenWrtScope, fakeIPNames []string, inlineClients bool) (obj, geoCodes) {
	inbounds := []obj{{"type": "redirect", "tag": tagTCPIn, "listen": "0.0.0.0", "listen_port": c.Intercept.TCPPort}}
	sniffIn := []string{tagTCPIn}
	var udpInbound obj
	if c.Intercept.Mode == model.InterceptTProxy {
		udpInbound = obj{"type": "tproxy", "tag": tagUDPIn, "listen": "0.0.0.0", "listen_port": c.Intercept.UDPPort, "network": "udp"}
		inbounds = append(inbounds, udpInbound)
		sniffIn = append(sniffIn, tagUDPIn)
	}

	if scope != nil {
		inbounds = append(inbounds, scopedTCPInbound(&scope.plan))
		sniffIn = append(sniffIn, tagScopedTCPIn)
	}
	ruleSets, blockSets, groupSets, geo := groupRuleSets(c, ruleSetDir, dnsRuleSetDir, nativeRuleSetDir)
	fakeIPActive := len(fakeIPNames) != 0
	rules := singBoxRoutePrelude(sniffIn, fakeIPActive, scope, blockSets, direct.tags, conflictingClients)
	clientSets, clientRules := direct.clientRouting(c.Groups, classes, ruleSetDir, groupSets, inlineClients)
	ruleSets = append(clientSets, ruleSets...)
	rules = append(rules, clientRules...)
	rules = append(rules, direct.sourceRules(networks, groupSets)...)
	if udpInbound != nil && len(direct.bindings) != 0 {
		// Once routes have populated the bound exits, keep a session using
		// one of them from carrying traffic meant for a different route.
		udpInbound["udp_mapping"] = "address_and_port_dependent"
	}

	route := obj{"rules": rules, "final": tagDirect}
	if len(ruleSets) > 0 {
		route["rule_set"] = ruleSets
	}
	cfg := obj{
		"log":       obj{"level": "warn", "timestamp": true},
		"inbounds":  inbounds,
		"outbounds": append(connectionOutbounds(c, conns, chains, subChains, direct.tags), direct.outbounds...),
		"route":     route,
	}
	if fakeIPActive {
		cfg["dns"] = obj{"final": "keenproxy-local", "servers": []obj{
			{"type": "local", "tag": "keenproxy-local"},
			{"type": fakeip.ResolveTransport, "tag": "keenproxy-real"},
			{"type": fakeip.MappingTransport, "tag": "keenproxy-mapping", "names": fakeIPNames},
		}}
	}
	if len(conns.endpoints) > 0 {
		cfg["endpoints"] = conns.endpoints
	}
	if slices.ContainsFunc(conns.endpoints, func(endpoint obj) bool { return endpoint["type"] == "wireguard" }) {
		// A Linux receive loop reserves one 64 KiB slot per datagram.
		// Keep router memory bounded across rebuilds while retaining batched reads.
		cfg["lx"] = obj{"wg": obj{"buffers": obj{"read_datagram_count": 32}}}
	}
	return cfg, geo
}

// singBoxRoutePrelude places destination recovery and shared guards before source policies.
func singBoxRoutePrelude(sniffIn []string, fakeIPActive bool, scope *compiledOpenWrtScope, blockSets []groupSet, tags map[string]string, conflictingClients []string) []obj {
	rules := []obj{{"inbound": sniffIn, "action": "sniff"}}
	if fakeIPActive {
		// Before sniffing, only an already recovered FakeIP destination has a
		// domain on these IP-only inbounds. Keep it authoritative over outer SNI.
		rules = []obj{
			{"inbound": sniffIn, "domain_regex": ".+", "action": "resolve", "server": "keenproxy-real", "strategy": "ipv4_only", "disable_cache": true},
			{"type": "logical", "mode": "and", "rules": []obj{{"inbound": sniffIn}, {"domain_regex": ".+", "invert": true}}, "action": "sniff"},
		}
	}
	if scope != nil {
		rules = appendScopedTCPRules(rules, scope, blockSets, outboundTag(scope.target, tags))
	}
	rules = append(rules, obj{"ip_is_private": true, "outbound": tagDirect})
	for _, b := range blockSets {
		r := b.match()
		r["action"] = "reject"
		rules = append(rules, r)
	}
	if len(conflictingClients) != 0 {
		rules = append(rules, obj{"source_ip_cidr": conflictingClients, "action": "reject"})
	}
	return rules
}

// connectionOutbounds supplies the same dependency graph to runtime and validation.
func connectionOutbounds(c *model.Config, conns connOut, chains []FailoverChain, subChains []SubscriptionChain, tags map[string]string) []obj {
	out := slices.Concat([]obj{{"type": "direct", "tag": tagDirect}}, conns.outbounds)
	out = appendDisabledConnectionAliases(out, c, tags)
	// Fallback switching closes existing connections; subscription switching keeps them.
	blockAdded := conns.blockedDetour
	addBlock := func() {
		if !blockAdded {
			out = append(out, blockOutbound())
			blockAdded = true
		}
	}
	for _, g := range ordinaryGroups(c) {
		if g.SubscriptionMember != "" && c.GroupTarget(g) == model.TargetBlock {
			addBlock()
			break
		}
	}
	for _, fc := range chains {
		if fc.Chain[0] == model.TargetBlock {
			addBlock()
		}
		out = append(out, selectorOutbound(fc.Tag, fc.Chain))
	}
	for _, sc := range subChains {
		if sc.Members[0] == model.TargetBlock {
			addBlock()
		}
		out = append(out, obj{
			"type": "selector", "tag": sc.Tag, "outbounds": sc.Members, "default": sc.Members[0],
			"interrupt_exist_connections": false,
		})
	}
	return out
}

// appendDisabledConnectionAliases keeps raw dependency tags without starting their disabled transports.
func appendDisabledConnectionAliases(out []obj, c *model.Config, tags map[string]string) []obj {
	for i := range c.Connections {
		cn := &c.Connections[i]
		if inactiveConnection(c, cn) {
			out = append(out, obj{"type": "selector", "tag": cn.ID, "outbounds": []string{tags[cn.ID]}})
		}
	}
	return out
}

func selectorOutbound(tag string, members []string) obj {
	return obj{
		"type": "selector", "tag": tag, "outbounds": members, "default": members[0],
		"interrupt_exist_connections": true,
	}
}

func blockOutbound() obj {
	return obj{"type": "block", "tag": model.TargetBlock}
}

// sourceRules preserves policy order while merging adjacent policies with
// identical routing behavior.
func (d *directRouting) sourceRules(pols []policy, groups []groupSet) []obj {
	var rules []obj
	for i := 0; i < len(pols); {
		p := pols[i]
		j := i + 1
		for j < len(pols) && sameSourceRoute(p, pols[j], d) {
			j++
		}
		var src []string
		for _, p := range pols[i:j] {
			src = append(src, p.source.String())
		}
		sort.Strings(src)
		switch p.mode {
		case model.ModeOff:
			rules = append(rules, obj{"source_ip_cidr": src, "outbound": tagDirect})
		case model.ModeFull:
			rules = append(rules, obj{"source_ip_cidr": src, "outbound": d.outbound(p.target, p.directSource)})
		case model.ModeSplit:
			rules = d.appendSplitSourceRules(rules, groups, src, p.directSource)
		}
		i = j
	}
	return rules
}

// appendSplitSourceRules keeps destination matching and inversion separate from
// the source for complex matches, then emits the Direct fallback.
func (d *directRouting) appendSplitSourceRules(rules []obj, groups []groupSet, src []string, source model.DirectSource) []obj {
	for _, g := range groups {
		if g.invert || g.dns || g.native {
			rules = append(rules, obj{
				"type": "logical", "mode": "and",
				"rules":    []obj{{"source_ip_cidr": src}, g.match()},
				"outbound": d.outbound(g.target, source),
			})
			continue
		}
		rules = append(rules, obj{"source_ip_cidr": src, "rule_set": g.tags, "outbound": d.outbound(g.target, source)})
	}
	return append(rules, obj{"source_ip_cidr": src, "outbound": d.outbound(model.TargetDirect, source)})
}

func sameSourceRoute(a, b policy, d *directRouting) bool {
	return a.mode == b.mode && (a.mode == model.ModeSplit || a.target == b.target) &&
		(a.directSource == b.directSource || (!d.applies(a) && !d.applies(b)))
}

// clientClass maps a resolved client policy to its shared address set.
func clientClass(p policy) string {
	switch {
	case p.class != "":
		return p.class
	case p.mode == model.ModeSplit:
		return classSplit
	case p.mode == model.ModeFull && p.target != "" && p.target != model.TargetDirect:
		return classFull + p.target
	default: // Full Direct shares the system Direct rule with Off; only Full is intercepted.
		return classOff
	}
}

// clientSourceClass pairs an engine tag with a disk name and optional split profile.
type clientSourceClass struct {
	tag          string
	filename     string
	profile      model.NDMSProfile
	base         string // bound variant's original class
	directSource model.DirectSource
	sources      []string
}

// boundClientMembers projects bound classes and just the ordinary class members
// whose system override suppresses a binding in their first matching network.
func (d *directRouting) boundClientMembers(classes []clientSourceClass, clients, networks []policy, conflicts []string) map[string][]string {
	rejected := func(source string) bool {
		_, found := slices.BinarySearch(conflicts, source)
		return found
	}
	members := d.systemOverrideMembers(clients, networks, rejected)
	for _, class := range classes {
		if class.base == "" {
			continue
		}
		sources := class.sources
		if len(conflicts) != 0 {
			sources = slices.DeleteFunc(slices.Clone(sources), rejected)
		}
		if len(sources) != 0 {
			if members == nil {
				members = make(map[string][]string)
			}
			members[class.tag] = sources
		}
	}
	return members
}

// systemOverrideMembers collects ordinary class members that suppress a network binding.
func (d *directRouting) systemOverrideMembers(clients, networks []policy, rejected func(string) bool) map[string][]string {
	var members map[string][]string
	for _, client := range clients {
		if i := client.systemOverrideNetwork; i == 0 || !d.applies(networks[i-1]) {
			continue
		}
		source := client.source.String()
		if rejected(source) {
			continue
		}
		if members == nil {
			members = make(map[string][]string)
		}
		tag := clientClass(client)
		members[tag] = append(members[tag], source)
	}
	for _, sources := range members {
		slices.Sort(sources)
	}
	return members
}

func fullClientSourceClass(id string) clientSourceClass {
	return clientSourceClass{tag: classFull + id, filename: FullClientRuleSetFilename(id)}
}

// clientClasses lists stable class names even when no clients currently occupy
// them. Subscription members are skipped: policy cannot target a member ID,
// so a per-member class would only accumulate unused rule-set files across
// credential rotations.
func clientClasses(c *model.Config) (classes []clientSourceClass, splitClasses map[string]string) {
	classes = []clientSourceClass{{tag: classOff, filename: classOff + ".json"}}
	for _, cn := range c.Connections {
		if cn.Subscription != "" {
			continue
		}
		classes = append(classes, fullClientSourceClass(cn.ID))
	}
	for _, s := range c.Subscriptions {
		classes = append(classes, fullClientSourceClass(s.ID))
	}
	classes = append(classes, clientSourceClass{tag: classSplit, filename: classSplit + ".json"})
	ordinal := 0
	for p := range c.NDMSRoutingProfiles() {
		ordinal++
		if !c.NDMSProfileParticipates(p) {
			continue
		}
		if splitClasses == nil {
			splitClasses = make(map[string]string)
		}
		tag := classSplit
		if !p.AllGroups {
			tag = classProfile + strconv.Itoa(ordinal-1)
			classes = append(classes, clientSourceClass{tag: tag, filename: tag + ".json", profile: p})
		}
		splitClasses[p.ID] = tag
	}
	return classes, splitClasses
}

// clientRouting orders client class rules before network rules: disabled
// clients, full-tunnel classes by connection, then split routing.
func (d *directRouting) clientRouting(configuredGroups []model.Group, classes []clientSourceClass, dir string, groups []groupSet, inline bool) (sets, rules []obj) {
	for _, spec := range classes {
		class := spec.tag
		base := spec.base
		if base == "" {
			base = class
		}
		outbound := func(target string) string { return d.outbound(target, spec.directSource) }
		if inline {
			sets = append(sets, obj{"type": "inline", "tag": class, "rules": []obj{{"source_ip_cidr": spec.sources}}})
		} else {
			sets = append(sets, obj{"type": "local", "tag": class, "format": "source", "path": filepath.Join(dir, spec.filename)})
		}
		switch {
		case base == classOff:
			rules = append(rules, obj{"rule_set": []string{class}, "outbound": outbound(model.TargetDirect)})
		case strings.HasPrefix(base, classFull):
			rules = append(rules, obj{"rule_set": []string{class}, "outbound": outbound(strings.TrimPrefix(base, classFull))})
		default: // split, optionally limited to a profile's assigned groups
			for _, g := range groups {
				if spec.profile.ID != "" && !configuredGroups[g.group].MatchesNDMSProfile(spec.profile) {
					continue
				}
				// Multiple rule_set values are ORed; use a logical rule for AND.
				rules = append(rules, obj{
					"type": "logical", "mode": "and",
					"rules":    []obj{{"rule_set": []string{class}}, g.match()},
					"outbound": outbound(g.target),
				})
			}
			rules = append(rules, obj{"rule_set": []string{class}, "outbound": outbound(model.TargetDirect)})
		}
	}
	return sets, rules
}

// clientRuleSets fills stable classes with current addresses and nonmatching empty placeholders.
func clientRuleSets(classes []clientSourceClass) (map[string][]byte, error) {
	out := map[string][]byte{}
	for _, spec := range classes {
		src := spec.sources
		if len(src) == 0 {
			src = []string{noSource}
		}
		raw, err := json.MarshalIndent(obj{"version": 3, "rules": []obj{{"source_ip_cidr": src}}}, "", "  ")
		if err != nil {
			return nil, err
		}
		out[spec.filename] = raw
	}
	return out, nil
}

// outboundTag resolves a target to direct, a fallback selector, or a connection.
func outboundTag(target string, tags map[string]string) string {
	if isDirect(target) {
		return tagDirect
	}
	if t, ok := tags[target]; ok {
		return t
	}
	return target
}

// mustPort relies on prior model validation and panics on an invalid listen address.
func mustPort(addr string) uint16 {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		panic(fmt.Sprintf("address %q was not checked by Validate: %v", addr, err))
	}
	return ap.Port()
}

// CountryRuleSet builds geoip-<code>.json with a nonmatching placeholder when
// no prefixes are available; an empty condition would match all traffic.
func CountryRuleSet(prefixes []netip.Prefix) []byte {
	cidrs := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		cidrs = append(cidrs, p.String())
	}
	if len(cidrs) == 0 {
		cidrs = []string{noSource}
	}
	raw, _ := json.Marshal(obj{"version": 3, "rules": []obj{{"ip_cidr": cidrs}}})
	return raw
}
